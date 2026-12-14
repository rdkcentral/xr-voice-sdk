/*
##########################################################################
# If not stated otherwise in this file or this component's LICENSE
# file the following copyright and licenses apply:
#
# Copyright 2026 RDK Management
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
##########################################################################
*/
#ifdef USE_RDKE_HAL

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
#include <jansson.h>
#include <pthread.h>
#include <dlfcn.h>

#include <xr_voice_sdk.h>

#include "vsdk_ffv_adapter.h"

#define VSDK_FFV_HAL_OBJ_MAGIC   (0x7668646f) // "vhdo"
#define VSDK_FFV_INPUT_OBJ_MAGIC (0x7668696f) // "vhio"
#define VSDK_FFV_READ_TIMEOUT_MS         (200) // Longest the audio thread waits for one frame of PCM
#define VSDK_FFV_DRAIN_CHUNK_BYTES       (4096)
#define VSDK_FFV_DRAIN_MAX_BYTES         (10 * 16000 * sizeof(int16_t)) // Bounds a LIVE drain if the HAL keeps the pipe full

typedef struct vsdk_ffv_hal_obj   vsdk_ffv_hal_obj_t;
typedef struct vsdk_ffv_input_obj vsdk_ffv_input_obj_t;

struct vsdk_ffv_input_obj {
   uint32_t                 magic;
   vsdk_ffv_hal_obj_t      *hal_obj;
   FFVhalFileDescriptor     fd;
   const char              *channel_type;
   xraudio_devices_input_t  source;
   uint64_t                 bytes_read_total;
};

struct vsdk_ffv_hal_obj {
   uint32_t                    magic;
   xr_ffv_hal_plugin_func_t   *ffv_api;
   FFVhalHandle                ffv_handle;
   FFVhalControlHandle         ffv_controller;
   xraudio_hal_msg_callback_t  callback;
   xraudio_power_mode_t        power_mode;
   bool                        privacy_mode;
   xraudio_devices_input_t     source;
   uint32_t                   stream_start_sample;   // Sample of the keyword channel at which the delivered stream starts, 0 delivers all of it
   bool                       stream_live_pending;   // Discard the audio already buffered in the pipe before the next frame
   int32_t                    end_of_command_sample;
   bool                       end_of_command_pending;
   bool                       end_of_command_timed_out;
   vsdk_ffv_input_obj_t      *keyword_input; // Open keyword input, so power mode changes can close and reopen its channel
   // xraudio closes the input from the API thread while the audio thread can still be reading it, so the input object is
   // owned by the HAL object and outlives input_close. A closed input has magic 0, which makes reads fail safely.
   vsdk_ffv_input_obj_t        keyword_input_storage;
};

// Threading: input_read, power_mode, keyword_detector_reset and input_open for an existing input run on the xraudio main
// thread. input_close runs on the API thread, so it only invalidates the input object and never frees it.
// The HAL callbacks run on other threads and only use the fields guarded by g_vsdk_ffv_session_mutex.
typedef struct {
   xr_ffv_hal_plugin_func_t *ffv_hal_interface_plugin;
   vsdk_ffv_hal_obj_t       *active_hal_obj;
   xraudio_hal_plugin_api_t  plugin_api;
} vsdk_ffv_adapter_t;

static vsdk_ffv_adapter_t g_vsdk_ffv_adapter = {0};
static pthread_mutex_t g_vsdk_ffv_session_mutex = PTHREAD_MUTEX_INITIALIZER;

// Guards active_hal_obj and counts the HAL callbacks using it, so close can wait for them before freeing the object.
// The lock is only held to update the pointer and counter, never across a call into the HAL or xraudio.
static pthread_mutex_t g_vsdk_ffv_active_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_vsdk_ffv_active_cond  = PTHREAD_COND_INITIALIZER;
static uint32_t        g_vsdk_ffv_active_users = 0;

static vsdk_ffv_hal_obj_t *vsdk_ffv_active_acquire(void) {
   pthread_mutex_lock(&g_vsdk_ffv_active_mutex);
   vsdk_ffv_hal_obj_t *obj = g_vsdk_ffv_adapter.active_hal_obj;
   if(obj != NULL) {
      g_vsdk_ffv_active_users++;
   }
   pthread_mutex_unlock(&g_vsdk_ffv_active_mutex);
   return(obj);
}

static void vsdk_ffv_active_wait_idle(void) {
   pthread_mutex_lock(&g_vsdk_ffv_active_mutex);
   while(g_vsdk_ffv_active_users > 0) {
      pthread_cond_wait(&g_vsdk_ffv_active_cond, &g_vsdk_ffv_active_mutex);
   }
   pthread_mutex_unlock(&g_vsdk_ffv_active_mutex);
}

static void vsdk_ffv_active_release(void) {
   pthread_mutex_lock(&g_vsdk_ffv_active_mutex);
   if(--g_vsdk_ffv_active_users == 0) {
      pthread_cond_broadcast(&g_vsdk_ffv_active_cond);
   }
   pthread_mutex_unlock(&g_vsdk_ffv_active_mutex);
}

static FFVhalPowerMode_t vsdk_ffv_power_mode_from_xraudio(xraudio_power_mode_t power_mode) {
   switch(power_mode) {
      case XRAUDIO_POWER_MODE_FULL:  return(FULL_POWER);
      case XRAUDIO_POWER_MODE_LOW:   return(STANDBY);
      case XRAUDIO_POWER_MODE_SLEEP: return(DEEP_SLEEP);
      default:                       return(NONE);
   }
}

// The HAL only allows the keyword channel to be open in standby or full power
static bool vsdk_ffv_keyword_channel_allowed(vsdk_ffv_hal_obj_t *obj) {
   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   FFVhalPowerMode_t mode = vsdk_ffv_power_mode_from_xraudio(obj->power_mode);
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);
   return((mode == STANDBY) || (mode == FULL_POWER));
}

static bool vsdk_ffv_source_is_local(xraudio_devices_input_t source) {
   return((XRAUDIO_DEVICE_INPUT_LOCAL_GET(source) != XRAUDIO_DEVICE_INPUT_NONE) || (source == XRAUDIO_DEVICE_INPUT_FF));
}

// Forgets the keyword and stream origin of the previous channel. Called when the keyword channel is reopened.
static void vsdk_ffv_stream_state_reset(vsdk_ffv_hal_obj_t *obj) {
   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   obj->stream_start_sample    = 0;
   obj->stream_live_pending    = false;
   obj->end_of_command_pending = false;
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);
}

static void vsdk_ffv_read_deadline_set(struct timespec *deadline) {
   clock_gettime(CLOCK_MONOTONIC, deadline);
   deadline->tv_sec  += VSDK_FFV_READ_TIMEOUT_MS / 1000;
   deadline->tv_nsec += (long)(VSDK_FFV_READ_TIMEOUT_MS % 1000) * 1000000L;
   if(deadline->tv_nsec >= 1000000000L) {
      deadline->tv_sec++;
      deadline->tv_nsec -= 1000000000L;
   }
}

static bool vsdk_ffv_emit_session_request(vsdk_ffv_hal_obj_t *obj) {
   if((obj == NULL) || (obj->callback == NULL)) {
      XLOGD_ERROR("Invalid FFV HAL object or callback");
      return(false);
   }

   XLOGD_INFO("");

   xraudio_hal_msg_session_request_t msg;
   memset(&msg, 0, sizeof(msg));
   msg.header.type   = XRAUDIO_MSG_TYPE_SESSION_REQUEST;
   msg.header.source = obj->source;
   return(obj->callback(&msg));
}

static bool vsdk_ffv_stream_params_get(vsdk_ffv_hal_obj_t *obj, xraudio_hal_stream_params_t *stream_params) {
   if(stream_params == NULL) {
      XLOGD_ERROR("Invalid FFV stream parameters");
      return(false);
   }
   memset(stream_params, 0, sizeof(*stream_params));
   if((obj == NULL) || (obj->magic != VSDK_FFV_HAL_OBJ_MAGIC) ||
      (obj->ffv_api == NULL) || (obj->ffv_api->get_keyword_meta_data == NULL)) {
      XLOGD_ERROR("FFV HAL keyword metadata API unavailable");
      return(false);
   }

   unsigned char *metadata = NULL;
   FFVhalApiStatus_t status = obj->ffv_api->get_keyword_meta_data(obj->ffv_handle, &metadata);
   if((status != EX_NONE) || (metadata == NULL)) {
      XLOGD_ERROR("FFV HAL keyword metadata unavailable, status %d", status);
      return(false);
   }

   json_error_t error;
   json_t *root = json_loads((const char *)metadata, 0, &error);
   if(root == NULL) {
      XLOGD_ERROR("Invalid FFV HAL keyword metadata at line %d: %s", error.line, error.text);
      return(false);
   }
   json_t *wuw = json_object_get(root, "wuw");
   json_t *sowuw = json_object_get(wuw, "sowuw");
   json_t *eowuw = json_object_get(wuw, "eowuw");
   if(!json_is_integer(sowuw) || !json_is_integer(eowuw)) {
      XLOGD_ERROR("FFV HAL keyword metadata requires integer wuw.sowuw and wuw.eowuw");
      json_decref(root);
      return(false);
   }

   json_t *detector = json_object_get(wuw, "detector");
   json_t *gain = json_object_get(detector, "gain");
   json_t *sensitivity = json_object_get(detector, "keywordSensitivity");
   if(!json_is_number(gain) || !json_is_number(sensitivity)) {
      XLOGD_WARN("FFV HAL keyword metadata has no numeric wuw.detector.gain or keywordSensitivity, defaulting to 0");
   }

   json_int_t begin = json_integer_value(sowuw);
   json_int_t end = json_integer_value(eowuw);
   if((begin < 0) || (end <= begin) || (end > INT32_MAX)) {
      XLOGD_ERROR("FFV HAL keyword sample offsets are invalid or out of range");
      json_decref(root);
      return(false);
   }
   XLOGD_INFO("FFV keyword metadata begin %d end %d", (int)begin, (int)end);

   // The HAL delivers its leading audio ahead of the keyword (ffv_leading_samples), so the whole pipe is streamed and the
   // keyword is reported where the HAL says it is
   stream_params->kwd_pre   = 0;
   stream_params->kwd_begin = (int32_t)begin;
   stream_params->kwd_end   = (int32_t)end;
   stream_params->keyword_detector = "ffv-hal";
   stream_params->dsp_name = "ffv-hal";
   stream_params->dsp_kwd_gain = json_is_number(gain) ? json_number_value(gain) : 0;
   stream_params->sensitivity = json_is_number(sensitivity) ? json_number_value(sensitivity) : 0;
   // Peak power is not exposed by the HAL metadata; zero means no DGA update.
   stream_params->kwd_peak_power_dBFS = 0;
   stream_params->valid = true;
   json_decref(root);
   XLOGD_INFO("FFV keyword endpoints pre %d begin %d end %d",
              stream_params->kwd_pre, stream_params->kwd_begin, stream_params->kwd_end);
   return(true);
}

static void vsdk_ffv_emit_session_begin(vsdk_ffv_hal_obj_t *obj) {
   if((obj == NULL) || (obj->callback == NULL)) {
      return;
   }

   XLOGD_INFO("");

   xraudio_hal_msg_session_begin_t msg;
   memset(&msg, 0, sizeof(msg));
   msg.header.type            = XRAUDIO_MSG_TYPE_SESSION_BEGIN;
   msg.header.source          = obj->source;
   msg.format.container       = XRAUDIO_CONTAINER_NONE;
   msg.format.encoding.type   = XRAUDIO_ENCODING_PCM;
   msg.format.sample_rate     = 16000;
   msg.format.sample_size     = 2;
   msg.format.channel_qty     = 1;
   msg.stream_params.valid    = vsdk_ffv_stream_params_get(obj, &msg.stream_params);

   obj->callback(&msg);
}

static void vsdk_ffv_emit_session_end(vsdk_ffv_hal_obj_t *obj) {
   if((obj == NULL) || (obj->callback == NULL)) {
      return;
   }

   xraudio_hal_msg_session_end_t msg;
   memset(&msg, 0, sizeof(msg));
   msg.header.type   = XRAUDIO_MSG_TYPE_SESSION_END;
   msg.header.source = obj->source;
   obj->callback(&msg);
}

// Asks xraudio to re-arm keyword detection. The channel is reopened on the xraudio main thread, not on this HAL thread.
static void vsdk_ffv_emit_detect_restart(vsdk_ffv_hal_obj_t *obj) {
   if((obj == NULL) || (obj->callback == NULL)) {
      return;
   }

   xraudio_hal_msg_detect_restart_t msg;
   memset(&msg, 0, sizeof(msg));
   msg.header.type   = XRAUDIO_MSG_TYPE_DETECT_RESTART;
   msg.header.source = obj->source;
   if(!obj->callback(&msg)) {
      XLOGD_WARN("FFV keyword detection re-arm request was not accepted");
   }
}

static void vsdk_ffv_on_state_changed_cb(FFVhalState_t oldState, FFVhalState_t newState) {
   (void)oldState;
   (void)newState;
   //Do we need to do anything, given that the HAL changed state because the VDSK requested it?
   //Currently we're assuming the state becomes ready once opened, is there reason not to assume that?
   XLOGD_INFO("FFV HAL state changed from %d to %d", oldState, newState);
}

static void vsdk_ffv_on_entered_power_mode_cb(FFVhalPowerMode_t powerMode) {
   (void)powerMode;
   //Do we need to do anything here given that the HAL changed power mode because vsdk said to?
   XLOGD_INFO("FFV HAL entered power mode %d", powerMode);
}

static const char *vsdk_ffv_failure_code_str(FFVhalFailureCode_t failureCode) {
   switch(failureCode) {
      case SUB_COMPONENT_FAILURE: return("SUB_COMPONENT_FAILURE");
      case IO_FAILURE:            return("IO_FAILURE");
      default:                    return("UNKNOWN");
   }
}

static void vsdk_ffv_on_hardware_failed_cb(FFVhalFailureCode_t failureCode) {

   XLOGD_ERROR("FFV HAL hardware failure <%s> (%d)", vsdk_ffv_failure_code_str(failureCode), failureCode);
   vsdk_ffv_hal_obj_t *active = vsdk_ffv_active_acquire();
   if(active == NULL) {
      return;
   }
   if(active->callback == NULL) {
      vsdk_ffv_active_release();
      return;
   }

   // If a session is active, force an end before reporting the input error.
   vsdk_ffv_emit_session_end(active);

   xraudio_hal_msg_input_error_t msg;
   memset(&msg, 0, sizeof(msg));
   msg.header.type   = XRAUDIO_MSG_TYPE_INPUT_ERROR;
   msg.header.source = active->source;
   active->callback(&msg);
   vsdk_ffv_active_release();
}

static void vsdk_ffv_on_keyword_detected_cb(void) {
   XLOGD_INFO("");
   vsdk_ffv_hal_obj_t *active = vsdk_ffv_active_acquire();
   if(active == NULL) {
      XLOGD_ERROR("FFV HAL keyword detected but no active HAL object");
      return;
   }
   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   xraudio_power_mode_t power_mode = active->power_mode;
   bool privacy_mode = active->privacy_mode;
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);
   if(privacy_mode) {
      XLOGD_WARN("Received keyword detection in privacy mode, ignoring");
      vsdk_ffv_emit_detect_restart(active);
   } else if(power_mode != XRAUDIO_POWER_MODE_FULL) {
      XLOGD_INFO("Deferring FFV keyword session to Control Manager in power mode <%s>",
                 xraudio_power_mode_str(power_mode));
   } else {
      XLOGD_INFO("FFV keyword detected in power mode <%s>, starting session", xraudio_power_mode_str(power_mode));
      if(!vsdk_ffv_emit_session_request(active)) {
         XLOGD_WARN("FFV keyword session request denied, not starting a session");
      } else {
         vsdk_ffv_emit_session_begin(active);
      }
   }
   vsdk_ffv_active_release();
}

static void vsdk_ffv_on_end_of_command_cb(int32_t sampleOffset, bool timedOut) {
   XLOGD_INFO("end of command detected at sample offset %d, timed out=%d", sampleOffset, timedOut);
   vsdk_ffv_hal_obj_t *active = vsdk_ffv_active_acquire();
   if(active == NULL) {
      XLOGD_ERROR("FFV HAL end of command detected but no active HAL object");
      return;
   }
   if(sampleOffset < 0) {
      XLOGD_ERROR("FFV HAL reported invalid end-of-command sample offset %d", sampleOffset);
   } else {
      pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
      active->end_of_command_sample = sampleOffset;
      active->end_of_command_timed_out = timedOut;
      active->end_of_command_pending = true;
      pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);
   }
   vsdk_ffv_active_release();
}

//This function is currently unused
static void vsdk_ffv_adapter_version(xraudio_version_info_t *version_info, uint32_t *qty) {
   if((version_info == NULL) || (qty == NULL) || (*qty == 0)) {
      XLOGD_ERROR("Invalid parameters to vsdk_ffv_adapter_version");
      return;
   }
   XLOGD_INFO("vsdk_ffv_adapter_version called, returning version info");
   version_info[0].name      = "ffv-hal-interface-adapter";
   version_info[0].version   = "1.0";
   version_info[0].branch    = "main";
   version_info[0].commit_id = "n/a";
   *qty = 1;
}

static bool vsdk_ffv_adapter_init(json_t *obj_config) {
   (void)obj_config;

   if(g_vsdk_ffv_adapter.ffv_hal_interface_plugin == NULL) {
      XLOGD_ERROR("FFV HAL interface plugin not loaded");
      return(false);
   }
   return(true);
}

static void vsdk_ffv_adapter_capabilities_get(xraudio_hal_capabilities *caps) {
   if(caps == NULL) {
      XLOGD_ERROR("Invalid parameters");
      return;
   }
   memset(caps, 0, sizeof(*caps));
   XLOGD_INFO("xffv_hal_interface_plugin is %p", g_vsdk_ffv_adapter.ffv_hal_interface_plugin);

   xr_ffv_hal_plugin_func_t *ffv_api = g_vsdk_ffv_adapter.ffv_hal_interface_plugin;
   if((ffv_api == NULL) || (ffv_api->get_handle == NULL) || (ffv_api->get_capabilities == NULL) || (ffv_api->destroy == NULL)) {
      return;
   }

   vsdk_ffv_hal_obj_t *active_obj = vsdk_ffv_active_acquire(); // keeps the open adapter's handle alive while it is used
   bool temp_handle = (active_obj == NULL) || (active_obj->ffv_handle == NULL);
   FFVhalHandle handle = temp_handle ? ffv_api->get_handle() : active_obj->ffv_handle;
   if(handle == NULL) {
      XLOGD_ERROR("FFV HAL handle is NULL");
      if(active_obj != NULL) {
         vsdk_ffv_active_release();
      }
      return;
   }

   FFVhalCapabilities_t ffv_caps;
   memset(&ffv_caps, 0, sizeof(ffv_caps));
   FFVhalApiStatus_t status = ffv_api->get_capabilities(handle, &ffv_caps);
   if(status == EX_NONE) {
      caps->input_qty      = 1;
      caps->input_caps[0]  = XRAUDIO_CAPS_INPUT_LOCAL | XRAUDIO_CAPS_INPUT_SELECT;
      if(ffv_caps.channelTypes[0] != NULL || ffv_caps.channelTypes[1] != NULL) {
         caps->input_caps[0] |= XRAUDIO_CAPS_INPUT_EOS_DETECTION;
      }
      caps->output_qty = 0;
   }
   if(temp_handle) { // adapter_open obtains its own handle
      ffv_api->destroy(handle);
   }
   if(active_obj != NULL) {
      vsdk_ffv_active_release();
   }
}

static bool vsdk_ffv_adapter_dsp_config_get(xraudio_hal_dsp_config_t *dsp_config) {
   if(dsp_config == NULL) {
      XLOGD_ERROR("Invalid parameters");
      return(false);
   }
   XLOGD_INFO("");
   memset(dsp_config, 0, sizeof(*dsp_config));
   dsp_config->ppr_enabled               = false;
   dsp_config->dga_enabled               = false;
   dsp_config->eos_enabled               = true;
   dsp_config->input_asr_max_channel_qty = XRAUDIO_INPUT_ASR_MAX_CHANNEL_QTY;
   dsp_config->input_kwd_max_channel_qty = XRAUDIO_INPUT_KWD_MAX_CHANNEL_QTY;
   dsp_config->aop_adjust                = 0.0f;
   dsp_config->dsp_output_override_enable= false;
   return(true);
}

static bool vsdk_ffv_adapter_available_devices_get(xraudio_devices_input_t *inputs, uint32_t input_qty_max, xraudio_devices_output_t *outputs, uint32_t output_qty_max) {
   if((inputs == NULL) || (input_qty_max < 1) || (outputs == NULL) || (output_qty_max < 1)) {
      XLOGD_ERROR("Invalid parameters");
      return(false);
   }

   memset(inputs, 0, sizeof(*inputs) * input_qty_max);
   memset(outputs, 0, sizeof(*outputs) * output_qty_max);

   inputs[0] = XRAUDIO_DEVICE_INPUT_SINGLE;
   outputs[0] = XRAUDIO_DEVICE_OUTPUT_NONE;
   return(true);
}

static xraudio_hal_obj_t vsdk_ffv_adapter_open(bool debug, xraudio_power_mode_t power_mode, bool privacy_mode, xraudio_hal_msg_callback_t callback) {
   (void)debug;

   xr_ffv_hal_plugin_func_t *ffv_api = g_vsdk_ffv_adapter.ffv_hal_interface_plugin;

   if((ffv_api == NULL) ||
      (ffv_api->get_handle == NULL) ||
      (ffv_api->register_event_listeners == NULL) ||
      (ffv_api->open == NULL) ||
      (ffv_api->close == NULL) ||
      (ffv_api->unregister_event_listeners == NULL) ||
      (ffv_api->destroy == NULL)) {
      XLOGD_ERROR("FFV HAL interface API incomplete");
      return(NULL);
   }

   vsdk_ffv_hal_obj_t *obj = (vsdk_ffv_hal_obj_t *)calloc(1, sizeof(*obj));
   if(obj == NULL) {
      return(NULL);
   }

   obj->magic        = VSDK_FFV_HAL_OBJ_MAGIC;
   obj->ffv_api      = ffv_api;
   obj->callback     = callback;
   obj->power_mode   = power_mode;
   obj->privacy_mode = privacy_mode;
   obj->source       = XRAUDIO_DEVICE_INPUT_SINGLE;

   obj->ffv_handle = ffv_api->get_handle();
   if(obj->ffv_handle == NULL) {
      XLOGD_ERROR("FFVhal_getService failed");
      free(obj);
      return(NULL);
   }

   if(ffv_api->register_event_listeners(obj->ffv_handle,
                                        vsdk_ffv_on_state_changed_cb,
                                        vsdk_ffv_on_entered_power_mode_cb,
                                        vsdk_ffv_on_hardware_failed_cb) != EX_NONE) {
      XLOGD_ERROR("FFVhal_registerEventListeners failed");
      ffv_api->destroy(obj->ffv_handle);
      free(obj);
      return(NULL);
   }

   XLOGD_INFO("Opening FFV HAL adapter with power mode <%d> privacy mode <%d>", power_mode, privacy_mode);
   if(ffv_api->open(obj->ffv_handle, vsdk_ffv_on_keyword_detected_cb, vsdk_ffv_on_end_of_command_cb, &obj->ffv_controller) != EX_NONE) {
      XLOGD_ERROR("FFVhal_open failed");
      ffv_api->unregister_event_listeners(obj->ffv_handle,
                                          vsdk_ffv_on_state_changed_cb,
                                          vsdk_ffv_on_entered_power_mode_cb,
                                          vsdk_ffv_on_hardware_failed_cb);
      ffv_api->destroy(obj->ffv_handle);
      free(obj);
      return(NULL);
   }

   if(ffv_api->set_power_mode(obj->ffv_controller, vsdk_ffv_power_mode_from_xraudio(power_mode)) != EX_NONE) {
      XLOGD_WARN("FFVhal_setPowerMode failed");
   }
   if(ffv_api->set_privacy_state(obj->ffv_controller, privacy_mode) != EX_NONE) {
      XLOGD_ERROR("FFVhal_setPrivacyState <%s> failed. Keeping the HAL open for privacy mode changes.", privacy_mode ? "ON" : "OFF");
   }

   pthread_mutex_lock(&g_vsdk_ffv_active_mutex);
   g_vsdk_ffv_adapter.active_hal_obj = obj;
   pthread_mutex_unlock(&g_vsdk_ffv_active_mutex);
   XLOGD_INFO("FFV HAL adapter opened successfully");
   XLOGD_INFO("source is 0x%x", obj->source);
   return((xraudio_hal_obj_t)obj);
}

static bool vsdk_ffv_adapter_power_mode(xraudio_hal_obj_t hal_obj, xraudio_power_mode_t power_mode) {
   vsdk_ffv_hal_obj_t *obj = (vsdk_ffv_hal_obj_t *)hal_obj;
   XLOGD_INFO("power mode <%s>", xraudio_power_mode_str(power_mode));
   if((obj == NULL) || (obj->magic != VSDK_FFV_HAL_OBJ_MAGIC) || (obj->ffv_api == NULL) || (obj->ffv_api->set_power_mode == NULL)) {
      return(false);
   }

   // The HAL only changes power mode with every channel closed
   vsdk_ffv_input_obj_t *input = obj->keyword_input;
   if((input != NULL) && (input->fd >= 0) && (obj->ffv_api->close_channel != NULL)) {
      if(obj->ffv_api->close_channel(obj->ffv_controller, input->channel_type) != EX_NONE) {
         XLOGD_ERROR("FFV HAL keyword channel close failed before power mode change");
         return(false);
      }
      input->fd = -1;
   }

   FFVhalPowerMode_t ffv_power_mode = vsdk_ffv_power_mode_from_xraudio(power_mode);
   bool result = (obj->ffv_api->set_power_mode(obj->ffv_controller, ffv_power_mode) == EX_NONE);
   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   if(result) {
      obj->power_mode = power_mode;
   }
   xraudio_power_mode_t current_power_mode = obj->power_mode;
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);

   // The keyword channel can only be open in standby or full power. Reopen it even if the change failed so detection keeps running in the previous mode.
   FFVhalPowerMode_t current_mode = vsdk_ffv_power_mode_from_xraudio(current_power_mode);
   if((input != NULL) && (input->fd < 0) && ((current_mode == STANDBY) || (current_mode == FULL_POWER)) && (obj->ffv_api->open_channel != NULL)) {
      FFVhalFileDescriptor fd = -1;
      if((obj->ffv_api->open_channel(obj->ffv_controller, input->channel_type, &fd) != EX_NONE) || (fd < 0)) {
         XLOGD_ERROR("FFV HAL keyword channel reopen failed after power mode change");
         return(false);
      }
      input->fd = fd;
      input->bytes_read_total = 0;
      vsdk_ffv_stream_state_reset(obj);
      XLOGD_INFO("FFV keyword channel reopened after power mode change, fd %d", fd);
   }
   return(result);
}

static bool vsdk_ffv_adapter_privacy_mode(xraudio_hal_obj_t hal_obj, bool enable) {
   vsdk_ffv_hal_obj_t *obj = (vsdk_ffv_hal_obj_t *)hal_obj;
   XLOGD_INFO("enable <%d>", enable);
   if((obj == NULL) || (obj->magic != VSDK_FFV_HAL_OBJ_MAGIC) || (obj->ffv_api == NULL) || (obj->ffv_api->set_privacy_state == NULL)) {
      return(false);
   }
   if(obj->ffv_api->set_privacy_state(obj->ffv_controller, enable) != EX_NONE) {
      return(false);
   }
   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   obj->privacy_mode = enable;
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);
   return(true);
}

static bool vsdk_ffv_adapter_privacy_mode_get(xraudio_hal_obj_t hal_obj, bool *enabled) {
   vsdk_ffv_hal_obj_t *obj = (vsdk_ffv_hal_obj_t *)hal_obj;

   if((obj == NULL) || (obj->magic != VSDK_FFV_HAL_OBJ_MAGIC) || (enabled == NULL)) {
      XLOGD_ERROR("invalid parameters (obj %p, magic 0x%x, enabled %p)", obj, (obj != NULL) ? obj->magic : 0, enabled);
      return(false);
   }

   FFVhalStatus_t status = {0};
   FFVhalApiStatus_t result = obj->ffv_api->get_status(obj->ffv_handle, &status);
   if(result != EX_NONE) {
      XLOGD_ERROR("FFV HAL get status failed <%d>", result);
      return(false);
   }

   *enabled = status.privacyStateActive;
   XLOGD_INFO("privacy mode enabled <%d>", *enabled);

   return(true);
}

// Called when the upper layers adopt a privacy state read from the HAL, so the state used to ignore keywords matches
// the one they report. The open-time confirmation doesn't come through here, because it keeps the requested state.
void vsdk_ffv_adapter_privacy_state_adopt(xraudio_hal_obj_t hal_obj, bool enabled) {
   vsdk_ffv_hal_obj_t *obj = (vsdk_ffv_hal_obj_t *)hal_obj;
   if((obj == NULL) || (obj->magic != VSDK_FFV_HAL_OBJ_MAGIC)) {
      return;
   }
   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   obj->privacy_mode = enabled;
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);
}

static void vsdk_ffv_adapter_close(xraudio_hal_obj_t hal_obj) {
   vsdk_ffv_hal_obj_t *obj = (vsdk_ffv_hal_obj_t *)hal_obj;
   XLOGD_INFO("");
   if((obj == NULL) || (obj->magic != VSDK_FFV_HAL_OBJ_MAGIC) || (obj->ffv_api == NULL)) {
      XLOGD_ERROR("invalid parameters (obj %p, magic 0x%x)", obj, (obj != NULL) ? obj->magic : 0);
      return;
   }

   // Stop new callbacks from picking up this object, then wait for those already running before it is freed
   pthread_mutex_lock(&g_vsdk_ffv_active_mutex);
   if(g_vsdk_ffv_adapter.active_hal_obj == obj) {
      g_vsdk_ffv_adapter.active_hal_obj = NULL;
   }
   pthread_mutex_unlock(&g_vsdk_ffv_active_mutex);

   if(obj->ffv_handle == NULL) {
      vsdk_ffv_active_wait_idle();
      obj->magic = 0;
      free(obj);
      return;
   }

   if(obj->ffv_api->close(obj->ffv_handle) != EX_NONE) {
      XLOGD_WARN("FFVhal_close failed");
   }

   if(obj->ffv_api->unregister_event_listeners(obj->ffv_handle,
                                               vsdk_ffv_on_state_changed_cb,
                                               vsdk_ffv_on_entered_power_mode_cb,
                                               vsdk_ffv_on_hardware_failed_cb) != EX_NONE) {
      XLOGD_WARN("FFVhal_unregisterEventListeners failed");
   }

   vsdk_ffv_active_wait_idle(); // callbacks in flight may still use the handle, so wait before destroying it
   obj->ffv_api->destroy(obj->ffv_handle);
   obj->ffv_handle = NULL;

   obj->magic = 0;
   free(obj);
   XLOGD_INFO("FFV HAL adapter closed");
}

static bool vsdk_ffv_adapter_thread_poll(void) {
   /* The FFV HAL status struct look like this
    *
    * typedef struct
    * {
    *    FFVhalPowerMode_t powerMode;       // current power mode
    *    bool keywordDetected;              // indicates if a keyword was detected on the "KEYWORD" channel
    *    bool privacyStateActive;           // indicates if privacy state is active
    *    int64_t vendorErrorCode;           // vendor specific error code to indicate an error condition
    * } FFVhalStatus_t;
    *
    * I don't think we need to poll the HAL here. We have callbacks and errors are returned by the HAL API calls.
    * 
    */
   return(true);
}

static xraudio_hal_input_obj_t vsdk_ffv_adapter_input_open(xraudio_hal_obj_t hal_obj, xraudio_devices_input_t device, xraudio_input_format_t format, xraudio_device_input_configuration_t *configuration) {

   XLOGD_DEBUG("container <%d> encoding <%d> sample_rate <%d> sample_size <%d> channel_qty <%d>", format.container, format.encoding.type, format.sample_rate, format.sample_size, format.channel_qty);

   if((configuration == NULL) || !vsdk_ffv_source_is_local(device) ||
      (format.container != XRAUDIO_CONTAINER_NONE) || (format.encoding.type != XRAUDIO_ENCODING_PCM) ||
      (format.sample_rate != 16000) || (format.sample_size != 2) || (format.channel_qty != 1)) {
      XLOGD_ERROR("FFV keyword input requires local 16 kHz, 16-bit mono PCM without a container");
      return(NULL);
   }

   vsdk_ffv_hal_obj_t *obj = NULL;
   vsdk_ffv_input_obj_t *existing = (vsdk_ffv_input_obj_t *)hal_obj;
   if((existing != NULL) && (existing->magic == VSDK_FFV_INPUT_OBJ_MAGIC)) {
      if((existing->source != device) || (existing->fd < 0)) {
         XLOGD_ERROR("Cannot reuse FFV input for device 0x%x", device);
         return(NULL);
      }
      obj = existing->hal_obj;
      configuration->fd = existing->fd;
      configuration->pcm_bit_qty = 16;
      XLOGD_INFO("called with existing input object, reusing HAL object");
      return((xraudio_hal_input_obj_t)existing);
   } else {
      obj = (vsdk_ffv_hal_obj_t *)hal_obj;
   }

   if((obj == NULL) || (obj->magic != VSDK_FFV_HAL_OBJ_MAGIC) || (obj->ffv_api == NULL) || (obj->ffv_api->open_channel == NULL)) {
      XLOGD_ERROR("Invalid FFV HAL input object or channel API");
      return(NULL);
   }

   if(obj->keyword_input_storage.magic == VSDK_FFV_INPUT_OBJ_MAGIC) {
      XLOGD_ERROR("FFV keyword input is already open");
      return(NULL);
   }

   if(!vsdk_ffv_keyword_channel_allowed(obj)) {
      XLOGD_WARN("FFV keyword channel cannot be opened in power mode <%s>", xraudio_power_mode_str(obj->power_mode));
      return(NULL);
   }

   const char *channel = "KEYWORD";
   FFVhalFileDescriptor fd = -1;
   XLOGD_INFO("channel %s, device 0x%x", channel, device);
   if(obj->ffv_api->open_channel(obj->ffv_controller, channel, &fd) != EX_NONE) {
      XLOGD_ERROR("FFVhal_open_channel failed for channel <%s>", channel);
      return(NULL);
   }

   vsdk_ffv_input_obj_t *input = &obj->keyword_input_storage;
   memset(input, 0, sizeof(*input));
   input->magic       = VSDK_FFV_INPUT_OBJ_MAGIC;
   input->hal_obj     = obj;
   input->fd          = fd;
   input->channel_type= channel;
   input->source      = device;
   obj->source        = device;
   obj->keyword_input = input;
   configuration->fd = fd;
   configuration->pcm_bit_qty = 16;

   return((xraudio_hal_input_obj_t)input);
}

static void vsdk_ffv_adapter_input_close(xraudio_hal_input_obj_t input_obj) {
   vsdk_ffv_input_obj_t *obj = (vsdk_ffv_input_obj_t *)input_obj;
   if((obj == NULL) || (obj->magic != VSDK_FFV_INPUT_OBJ_MAGIC) || (obj->hal_obj == NULL)) {
      XLOGD_ERROR("Invalid input object");
      return;
   }

   if(obj->hal_obj->keyword_input == obj) {
      obj->hal_obj->keyword_input = NULL;
   }

   if(obj->fd < 0) { // the channel is already closed, e.g. by a power mode change
      XLOGD_INFO("channel %s already closed", obj->channel_type);
   } else if((obj->hal_obj->ffv_api != NULL) && (obj->hal_obj->ffv_api->close_channel != NULL) && (obj->channel_type != NULL)) {
      if(obj->hal_obj->ffv_api->close_channel(obj->hal_obj->ffv_controller, obj->channel_type) != EX_NONE) {
         XLOGD_ERROR("FFVhal_close_channel failed for channel %s", obj->channel_type);
      }
   } else {
      XLOGD_ERROR("FFV HAL channel close API unavailable");
   }

   obj->magic = 0; // the storage belongs to the HAL object and is released with it
}

// This function is not used. Legacy HAL just returns 0 so we will emulate that.
static uint32_t vsdk_ffv_adapter_input_buffer_size_get(xraudio_hal_input_obj_t obj) {
   (void)obj;
   return(0);
}

// Discards up to max_bytes of the audio the HAL has already buffered in the pipe, without waiting for more to arrive. The
// HAL can still be writing a burst of buffered audio, so this is best effort and bounded. Returns the bytes discarded.
static uint64_t vsdk_ffv_input_discard(vsdk_ffv_input_obj_t *obj, uint64_t max_bytes) {
   uint8_t scratch[VSDK_FFV_DRAIN_CHUNK_BYTES];
   uint64_t drained = 0;
   if(max_bytes > VSDK_FFV_DRAIN_MAX_BYTES) {
      max_bytes = VSDK_FFV_DRAIN_MAX_BYTES;
   }
   while(drained < max_bytes) {
      struct pollfd pfd = { .fd = obj->fd, .events = POLLIN };
      int poll_rc = poll(&pfd, 1, 0);
      if((poll_rc < 0) && (errno == EINTR)) {
         continue;
      }
      if((poll_rc <= 0) || ((pfd.revents & POLLIN) == 0)) {
         break;
      }
      size_t chunk = ((max_bytes - drained) < sizeof(scratch)) ? (size_t)(max_bytes - drained) : sizeof(scratch);
      ssize_t rc = read(obj->fd, scratch, chunk);
      if(rc <= 0) {
         break; // a closed or failed pipe is reported by the read that follows
      }
      drained += (uint64_t)rc;
      obj->bytes_read_total += (uint64_t)rc;
   }
   return(drained);
}

// Discards audio until target_bytes of the channel have been consumed, waiting for the HAL to write what has not arrived
// yet. The wait is bounded by a single deadline that is not extended as data arrives, so the audio thread is never held
// longer than one frame timeout. Returns false if the target was not reached, so the caller can report it rather than
// stream audio from before the requested start.
static bool vsdk_ffv_input_skip_to(vsdk_ffv_input_obj_t *obj, uint64_t target_bytes) {
   uint8_t scratch[VSDK_FFV_DRAIN_CHUNK_BYTES];
   struct timespec deadline;
   vsdk_ffv_read_deadline_set(&deadline);

   while(obj->bytes_read_total < target_bytes) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      long long remaining_ms = ((long long)(deadline.tv_sec - now.tv_sec) * 1000) + ((deadline.tv_nsec - now.tv_nsec) / 1000000L);
      if(remaining_ms <= 0) {
         return(false);
      }
      struct pollfd pfd = { .fd = obj->fd, .events = POLLIN };
      int poll_rc = poll(&pfd, 1, (int)remaining_ms);
      if(poll_rc < 0) {
         if(errno == EINTR) {
            continue;
         }
         return(false);
      }
      if(poll_rc == 0) {
         continue; // The deadline check above ends the wait
      }
      if((pfd.revents & POLLIN) == 0) {
         return(false);
      }
      uint64_t remaining_bytes = target_bytes - obj->bytes_read_total;
      size_t chunk = (remaining_bytes < sizeof(scratch)) ? (size_t)remaining_bytes : sizeof(scratch);
      ssize_t rc = read(obj->fd, scratch, chunk);
      if(rc > 0) {
         obj->bytes_read_total += (uint64_t)rc;
      } else if((rc == 0) || ((errno != EINTR) && (errno != EAGAIN) && (errno != EWOULDBLOCK))) {
         return(false);
      }
   }
   return(true);
}

static int32_t vsdk_ffv_adapter_input_read(xraudio_hal_input_obj_t input_obj, uint8_t *data, uint32_t size, xraudio_eos_event_t *eos_event) {
   vsdk_ffv_input_obj_t *obj = (vsdk_ffv_input_obj_t *)input_obj;
   if((obj == NULL) || (obj->magic != VSDK_FFV_INPUT_OBJ_MAGIC) || (obj->hal_obj == NULL) || (data == NULL) ||
      (size == 0) || (size > INT32_MAX) || ((size % sizeof(int16_t)) != 0) || (obj->fd < 0)) {
      XLOGD_ERROR("Invalid FFV input read parameters");
      return(-1);
   }

   if(eos_event != NULL) {
      memset(eos_event, 0, sizeof(*eos_event));
   }

   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   uint64_t stream_start_bytes = (uint64_t)obj->hal_obj->stream_start_sample * sizeof(int16_t);
   bool drain_pending = obj->hal_obj->stream_live_pending;
   obj->hal_obj->stream_live_pending = false;
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);

   if(drain_pending) {
      uint64_t drained = vsdk_ffv_input_discard(obj, VSDK_FFV_DRAIN_MAX_BYTES);
      XLOGD_INFO("discarded %llu buffered bytes to start the stream live", (unsigned long long)drained);
   } else if(obj->bytes_read_total < stream_start_bytes) {
      // The start is never moved earlier, as that would deliver audio the caller asked to exclude. If the HAL has not
      // written up to the start in time, fail the read so the session ends instead of starting early.
      if(!vsdk_ffv_input_skip_to(obj, stream_start_bytes)) {
         XLOGD_ERROR("requested start sample %llu was not reached, FFV pipe at sample %llu",
                     (unsigned long long)(stream_start_bytes / sizeof(int16_t)), (unsigned long long)(obj->bytes_read_total / sizeof(int16_t)));
         return(-1);
      }
   }

   size_t bytes_read = 0;
   size_t frame_size = size;
   struct timespec deadline;
   vsdk_ffv_read_deadline_set(&deadline);

   while(bytes_read < frame_size) {
      // Bound the wait for data so the audio thread can still service stop, power and privacy requests if the HAL stalls
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      long long remaining_ms = ((long long)(deadline.tv_sec - now.tv_sec) * 1000) + ((deadline.tv_nsec - now.tv_nsec) / 1000000L);
      if(remaining_ms <= 0) {
         XLOGD_ERROR("FFV audio pipe timed out after %zu of %u bytes", bytes_read, size);
         return(-1);
      }
      struct pollfd pfd = { .fd = obj->fd, .events = POLLIN };
      int poll_rc = poll(&pfd, 1, (int)remaining_ms);
      if(poll_rc < 0) {
         if(errno == EINTR) {
            continue;
         }
         XLOGD_ERROR("FFV audio pipe poll failed: %s", strerror(errno));
         return(-1);
      }
      if(poll_rc == 0) {
         continue; // The deadline check above reports the timeout
      }
      if((pfd.revents & (POLLIN | POLLHUP)) == 0) {
         XLOGD_ERROR("FFV audio pipe unavailable, poll events 0x%x", pfd.revents);
         return(-1);
      }

      size_t read_size = frame_size - bytes_read;
      ssize_t rc = read(obj->fd, data + bytes_read, read_size);
      if(rc > 0) {
         size_t received = ((size_t)rc > read_size) ? read_size : (size_t)rc;
         obj->bytes_read_total += (uint64_t)received;
         bytes_read += received;
         continue;
      }
      if(rc == 0) {
         XLOGD_ERROR("FFV audio pipe closed after %zu of %u bytes", bytes_read, size);
         return(-1);
      }
      if((errno == EINTR) || (errno == EAGAIN) || (errno == EWOULDBLOCK)) {
         continue;
      }
      XLOGD_ERROR("FFV audio pipe read failed: %s", strerror(errno));
      return(-1);
   }
   bool session_ended = false;
   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   if((eos_event != NULL) && obj->hal_obj->end_of_command_pending &&
      (obj->bytes_read_total >= (uint64_t)obj->hal_obj->end_of_command_sample * sizeof(int16_t))) {
      XLOGD_INFO("FFV command audio drained through sample %llu, end of command %d, timed out=%d",
                 (unsigned long long)(obj->bytes_read_total / sizeof(int16_t)),
                 obj->hal_obj->end_of_command_sample, obj->hal_obj->end_of_command_timed_out);
      *eos_event = obj->hal_obj->end_of_command_timed_out ? XRAUDIO_EOS_EVENT_TIMEOUT_END : XRAUDIO_EOS_EVENT_ENDOFSPEECH;
      obj->hal_obj->end_of_command_pending = false;
      session_ended = true;
   }
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);
   if(session_ended) {
      vsdk_ffv_emit_session_end(obj->hal_obj);
   }
   return((int32_t)bytes_read);
}

static bool vsdk_ffv_adapter_input_mute(xraudio_hal_input_obj_t obj, xraudio_devices_input_t device, bool enable) {
   (void)obj;
   (void)device;
   (void)enable;
   return(true);
}

//This function is currently unused
static bool vsdk_ffv_adapter_input_focus(xraudio_hal_input_obj_t obj, xraudio_sdf_mode_t mode) {
   (void)obj;
   (void)mode;
   return(true);
}

static bool vsdk_ffv_adapter_input_stats(xraudio_hal_input_obj_t obj, xraudio_hal_input_stats_t *input_stats, bool reset) {
   (void)obj;
   (void)reset;
   if(input_stats != NULL) {
      memset(input_stats, 0, sizeof(*input_stats));
      input_stats->dsp_name = "ffv-hal";
   }
   return(true);
}

static bool vsdk_ffv_adapter_input_detection(xraudio_hal_input_obj_t obj, uint32_t chan, bool *ignore) {
   (void)obj;
   (void)chan;
   if(ignore != NULL) {
      *ignore = false;
   }
   return(true);
}

static bool vsdk_ffv_adapter_input_eos_cmd(xraudio_hal_input_obj_t obj, xraudio_eos_cmd_t cmd, uint32_t chan) {
   (void)obj;
   (void)cmd;
   (void)chan;
   return(true);
}

static bool vsdk_ffv_adapter_input_stream_params_get(xraudio_hal_input_obj_t obj, xraudio_hal_stream_params_t *stream_params) {
   if(stream_params == NULL) {
      XLOGD_ERROR("Invalid FFV stream parameters");
      return(false);
   }
   memset(stream_params, 0, sizeof(*stream_params));
   vsdk_ffv_input_obj_t *input = (vsdk_ffv_input_obj_t *)obj;
   if((input == NULL) || (input->magic != VSDK_FFV_INPUT_OBJ_MAGIC) || (input->hal_obj == NULL)) {
      XLOGD_ERROR("Invalid FFV input object");
      return(false);
   }
   return(vsdk_ffv_stream_params_get(input->hal_obj, stream_params));
}

// Selects where the delivered stream starts. start_sample counts from the first sample delivered by default, the
// coordinates of the stream params (the keyword begins at kwd_begin), so the caller can resolve an origin and offset
// from those endpoints. VSDK_FFV_STREAM_START_LIVE discards the audio already buffered in the pipe instead. Runs on
// the xraudio main thread when a record starts, before any read of the new stream.
static bool vsdk_ffv_adapter_input_stream_start_set(xraudio_hal_input_obj_t input_obj, uint32_t start_sample) {
   vsdk_ffv_input_obj_t *input = (vsdk_ffv_input_obj_t *)input_obj;
   if((input == NULL) || (input->magic != VSDK_FFV_INPUT_OBJ_MAGIC) || (input->hal_obj == NULL)) {
      XLOGD_ERROR("Invalid FFV input object");
      return(false);
   }
   vsdk_ffv_hal_obj_t *hal = input->hal_obj;
   bool live = (start_sample == VSDK_FFV_STREAM_START_LIVE);

   pthread_mutex_lock(&g_vsdk_ffv_session_mutex);
   if(!live) {
      hal->stream_start_sample = start_sample;
   } else {
      hal->stream_start_sample = 0; // everything the HAL had already buffered is discarded and the audio that follows is streamed
   }
   hal->stream_live_pending = live;
   pthread_mutex_unlock(&g_vsdk_ffv_session_mutex);

   if(!live && ((uint64_t)start_sample * sizeof(int16_t) < input->bytes_read_total)) {
      XLOGD_WARN("requested start sample %u was already read, streaming from the current point", start_sample);
   }
   XLOGD_INFO("stream start sample <%u> live <%s>", live ? 0 : start_sample, live ? "YES" : "NO");
   return(true);
}

static bool vsdk_ffv_adapter_input_keyword_detector_reset(xraudio_hal_input_obj_t input_obj) {
   vsdk_ffv_input_obj_t *obj = (vsdk_ffv_input_obj_t *)input_obj;
   if((obj == NULL) || (obj->magic != VSDK_FFV_INPUT_OBJ_MAGIC) || (obj->hal_obj == NULL) ||
      (obj->hal_obj->ffv_api == NULL) || (obj->hal_obj->ffv_api->close_channel == NULL) ||
      (obj->hal_obj->ffv_api->open_channel == NULL)) {
      XLOGD_ERROR("Invalid FFV input object or keyword channel API");
      return(false);
   }

   xr_ffv_hal_plugin_func_t *api = obj->hal_obj->ffv_api;
   if(obj->fd >= 0) { // A previous failed reopen leaves the channel closed, so only reopen it
      if(api->close_channel(obj->hal_obj->ffv_controller, obj->channel_type) != EX_NONE) {
         XLOGD_ERROR("FFV HAL keyword channel close failed while rearming detection");
         return(false);
      }
      obj->fd = -1;
   }
   obj->bytes_read_total = 0;
   vsdk_ffv_stream_state_reset(obj->hal_obj);

   // The channel is reopened by the power mode change that leaves sleep
   if(!vsdk_ffv_keyword_channel_allowed(obj->hal_obj)) {
      XLOGD_WARN("FFV keyword detection cannot be rearmed in power mode <%s>", xraudio_power_mode_str(obj->hal_obj->power_mode));
      return(false);
   }

   FFVhalFileDescriptor fd = -1;
   if((api->open_channel(obj->hal_obj->ffv_controller, obj->channel_type, &fd) != EX_NONE) || (fd < 0)) {
      XLOGD_ERROR("FFV HAL keyword channel reopen failed while rearming detection");
      return(false);
   }
   obj->fd = fd;
   XLOGD_INFO("FFV keyword detection rearmed, fd %d", fd);
   return(true);
}

static bool vsdk_ffv_adapter_input_test_mode(xraudio_hal_input_obj_t obj, bool enable) {
   (void)obj;
   (void)enable;
   return(true);
}

static bool vsdk_ffv_adapter_input_stream_latency_set(xraudio_hal_input_obj_t obj, xraudio_stream_latency_mode_t latency_mode) {
   (void)obj;
   (void)latency_mode;
   return(true);
}

static void vsdk_ffv_adapter_plugin_api_init(vsdk_ffv_adapter_t *vsdk_ffv_adapter) {
   vsdk_ffv_adapter->plugin_api = (xraudio_hal_plugin_api_t){
      .version                      = vsdk_ffv_adapter_version,
      .init                         = vsdk_ffv_adapter_init,
      .capabilities_get             = vsdk_ffv_adapter_capabilities_get,
      .dsp_config_get               = vsdk_ffv_adapter_dsp_config_get,
      .available_devices_get        = vsdk_ffv_adapter_available_devices_get,
      .open                         = vsdk_ffv_adapter_open,
      .power_mode                   = vsdk_ffv_adapter_power_mode,
      .privacy_mode                 = vsdk_ffv_adapter_privacy_mode,
      .privacy_mode_get             = vsdk_ffv_adapter_privacy_mode_get,
      .close                        = vsdk_ffv_adapter_close,
      .thread_poll                  = vsdk_ffv_adapter_thread_poll,
      .input_open                   = vsdk_ffv_adapter_input_open,
      .input_close                  = vsdk_ffv_adapter_input_close,
      .input_buffer_size_get        = vsdk_ffv_adapter_input_buffer_size_get,
      .input_read                   = vsdk_ffv_adapter_input_read,
      .input_mute                   = vsdk_ffv_adapter_input_mute,
      .input_focus                  = vsdk_ffv_adapter_input_focus,
      .input_stats                  = vsdk_ffv_adapter_input_stats,
      .input_detection              = vsdk_ffv_adapter_input_detection,
      .input_eos_cmd                = vsdk_ffv_adapter_input_eos_cmd,
      .input_stream_params_get      = vsdk_ffv_adapter_input_stream_params_get,
      .input_stream_start_set       = vsdk_ffv_adapter_input_stream_start_set,
      .input_keyword_detector_reset = vsdk_ffv_adapter_input_keyword_detector_reset,
      .input_test_mode              = vsdk_ffv_adapter_input_test_mode,
      .input_stream_latency_set     = vsdk_ffv_adapter_input_stream_latency_set,
      .output_open                  = NULL,
      .output_close                 = NULL,
      .output_buffer_size_get       = NULL,
      .output_write                 = NULL,
      .output_volume_set_int        = NULL,
      .output_volume_set_float      = NULL,
      .output_latency_get           = NULL,
   };
}

// Stubs used when the FFV HAL library does not export a function
static FFVhalHandle STUB_FFVhal_getService(void) {
   return(NULL);
}

static void STUB_FFVhal_destroy(FFVhalHandle handle) {
   (void)handle;
}

static FFVhalApiStatus_t STUB_FFVhal_GetCapabilities(FFVhalHandle handle, FFVhalCapabilities_t *pCapabilities) {
   (void)handle; (void)pCapabilities;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_getState(FFVhalHandle handle, FFVhalState_t *pState) {
   (void)handle; (void)pState;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_getStatus(FFVhalHandle handle, FFVhalStatus_t *pStatus) {
   (void)handle; (void)pStatus;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_getChannelStatus(FFVhalHandle handle, const char *pChannelType, FFVhalChannelStatus_t *pChannelStatus) {
   (void)handle; (void)pChannelType; (void)pChannelStatus;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_getKeywordMetaData(FFVhalHandle handle, unsigned char **ppMetaData) {
   (void)handle; (void)ppMetaData;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_setConfiguration(FFVhalHandle handle, char *pConfiguration) {
   (void)handle; (void)pConfiguration;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_registerEventListeners(FFVhalHandle handle, FFVhalOnStateChangedCb_t onStateChanged, FFVhalOnEnteredPowerModeCb_t onEnteredPowerMode, FFVhalOnHardwareFailedCb_t onHardwareFailed) {
   (void)handle; (void)onStateChanged; (void)onEnteredPowerMode; (void)onHardwareFailed;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_unregisterEventListeners(FFVhalHandle handle, FFVhalOnStateChangedCb_t onStateChanged, FFVhalOnEnteredPowerModeCb_t onEnteredPowerMode, FFVhalOnHardwareFailedCb_t onHardwareFailed) {
   (void)handle; (void)onStateChanged; (void)onEnteredPowerMode; (void)onHardwareFailed;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_open(FFVhalHandle handle, FFVhalOnKeywordDetectedCb_t onKeywordDetected, FFVhalOnEndOfCommand_t onEndOfCommand, FFVhalControlHandle *pControllerHandle) {
   (void)handle; (void)onKeywordDetected; (void)onEndOfCommand; (void)pControllerHandle;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_close(FFVhalHandle handle) {
   (void)handle;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_openChannel(FFVhalControlHandle controllerHandle, const char *pChannelType, FFVhalFileDescriptor *pFileDescriptor) {
   (void)controllerHandle; (void)pChannelType; (void)pFileDescriptor;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_closeChannel(FFVhalControlHandle controllerHandle, const char *pChannelType) {
   (void)controllerHandle; (void)pChannelType;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_setPrivacyState(FFVhalControlHandle controllerHandle, bool activate) {
   (void)controllerHandle; (void)activate;
   return(EX_UNSUPPORTED_OPERATION);
}

static FFVhalApiStatus_t STUB_FFVhal_setPowerMode(FFVhalControlHandle controllerHandle, FFVhalPowerMode_t powerMode) {
   (void)controllerHandle; (void)powerMode;
   return(EX_UNSUPPORTED_OPERATION);
}

static xr_ffv_hal_plugin_func_t g_vsdk_ffv_plugin_func;

// Resolves one FFVhal_* function from the HAL library, falling back to its stub if the library does not export it.
#define VSDK_FFV_DLSYM(handle, field, name, found) \
   do { \
      void *sym = dlsym((handle), #name); \
      if(sym == NULL) { \
         XLOGD_WARN("Failed to find FFV HAL function (" #name "), using STUB implementation"); \
         g_vsdk_ffv_plugin_func.field = STUB_##name; \
      } else { \
         *(void **)(&g_vsdk_ffv_plugin_func.field) = sym; \
         (found)++; \
      } \
   } while(0)

bool vsdk_ffv_adapter_plugin_load(void *handle) {
   if(handle == NULL) {
      XLOGD_ERROR("Invalid parameters");
      return(false);
   }

   uint32_t found = 0;

   dlerror(); // Clear any existing error
   VSDK_FFV_DLSYM(handle, get_handle,                 FFVhal_getService,             found);
   VSDK_FFV_DLSYM(handle, destroy,                    FFVhal_destroy,                found);
   VSDK_FFV_DLSYM(handle, get_capabilities,           FFVhal_GetCapabilities,        found);
   VSDK_FFV_DLSYM(handle, get_state,                  FFVhal_getState,               found);
   VSDK_FFV_DLSYM(handle, get_status,                 FFVhal_getStatus,              found);
   VSDK_FFV_DLSYM(handle, get_channel_status,         FFVhal_getChannelStatus,       found);
   VSDK_FFV_DLSYM(handle, get_keyword_meta_data,      FFVhal_getKeywordMetaData,     found);
   VSDK_FFV_DLSYM(handle, set_configuration,          FFVhal_setConfiguration,       found);
   VSDK_FFV_DLSYM(handle, register_event_listeners,   FFVhal_registerEventListeners, found);
   VSDK_FFV_DLSYM(handle, unregister_event_listeners, FFVhal_unregisterEventListeners, found);
   VSDK_FFV_DLSYM(handle, open,                       FFVhal_open,                   found);
   VSDK_FFV_DLSYM(handle, close,                      FFVhal_close,                  found);
   VSDK_FFV_DLSYM(handle, open_channel,               FFVhal_openChannel,            found);
   VSDK_FFV_DLSYM(handle, close_channel,              FFVhal_closeChannel,           found);
   VSDK_FFV_DLSYM(handle, set_privacy_state,          FFVhal_setPrivacyState,        found);
   VSDK_FFV_DLSYM(handle, set_power_mode,             FFVhal_setPowerMode,           found);
   dlerror(); // Discard the error text of the last failed lookup

   if(found == 0) {
      XLOGD_ERROR("Library does not provide any FFV HAL function");
      vsdk_ffv_adapter_plugin_unload();
      return(false);
   }

   g_vsdk_ffv_adapter.ffv_hal_interface_plugin = &g_vsdk_ffv_plugin_func;
   return(true);
}

void vsdk_ffv_adapter_plugin_unload(void) {
   g_vsdk_ffv_adapter.ffv_hal_interface_plugin = NULL;
   memset(&g_vsdk_ffv_plugin_func, 0, sizeof(g_vsdk_ffv_plugin_func));
}

xraudio_hal_plugin_api_t *vsdk_ffv_adapter_api_get(void) {
   if(g_vsdk_ffv_adapter.plugin_api.input_open == NULL) {
      vsdk_ffv_adapter_plugin_api_init(&g_vsdk_ffv_adapter);
   }
   return(&g_vsdk_ffv_adapter.plugin_api);
}

#endif
