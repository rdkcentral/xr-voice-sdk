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
#ifndef __VSDK_FFV_ADAPTER_H__
#define __VSDK_FFV_ADAPTER_H__

#ifdef USE_RDKE_HAL
#include "xraudio_hal.h"
#include "xr_ffv_hal_interface.h"

#ifdef __cplusplus
extern "C" {
#endif

// start_sample passed to input_stream_start_set to start the stream at the live point
#define VSDK_FFV_STREAM_START_LIVE (UINT32_MAX)

// Resolves the FFVhal_* functions of an opened FFV HAL library, using a stub for each one it does not provide.
// Returns false if the library provides none of them.
bool vsdk_ffv_adapter_plugin_load(void *handle);
// Must be called before the library is unloaded.
void vsdk_ffv_adapter_plugin_unload(void);
xraudio_hal_plugin_api_t *vsdk_ffv_adapter_api_get(void);
void vsdk_ffv_adapter_privacy_state_adopt(xraudio_hal_obj_t hal_obj, bool enabled);

#ifdef __cplusplus
}
#endif
#endif

#endif
