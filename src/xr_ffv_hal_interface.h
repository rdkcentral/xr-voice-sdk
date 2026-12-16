/*
 * If not stated otherwise in this file or this component's license file the
 * following copyright and licenses apply:
 *
 * Copyright 2026 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/
#ifndef SRC_XR_FFV_HAL_XR_FFV_HAL_INTERFACE_H_
#define SRC_XR_FFV_HAL_XR_FFV_HAL_INTERFACE_H_

#ifdef __cplusplus
extern "C" {
#endif

/// @file xr_ffv_hal_interface.h
///
/// @defgroup XR_FFV_HAL FFV - HAL
/// @{
///
/// @defgroup XR_FFV_HAL_DEFINITIONS Constants
/// @defgroup XR_FFV_HAL_ENUMS       Enumerations
/// @defgroup XR_FFV_HAL_STRUCTS     Structures
/// @defgroup XR_FFV_HAL_CALLBACKS   Callbacks
/// @defgroup XR_FFV_HAL_FUNCTIONS   Functions
///

/// @addtogroup XR_FFV_HAL_DEFINITIONS
/// @{
/// @brief Macros for constant values
/// @details The xr ffv hal API provides macros for some parameters which may change in the future.  Clients should use
/// these names to allow the client code to function correctly if the values change.

#include <jansson.h>
#include "xraudio_version.h"
#include "xraudio_common.h"
#include <xr_ffv_hal_plugin.h>

/// @}

/// @addtogroup XR_FFV_HAL_ENUMS
/// @{
/// @brief Enumerated Types
/// @details The xr ffv hal library provides enumerated types for logical groups of values.

/// @}

/// @addtogroup XR_FFV_HAL_STRUCTS
/// @{
/// @brief Structures
/// @details The xr ffv hal library provides structures for grouping of values.

/// @}

/// @addtogroup XR_FFV_HAL_CALLBACKS
/// @{
/// @brief Function callback definitions
/// @details The xr ffv hal client api provides callbacks that are used to inform the client of asynchronous events.

/// @brief xr ffv hal keyword callback
/// @details The xr ffv hal keyword detection callback is used to inform the client of a keyword detection on the KEYWORD channel.
typedef void (*xr_ffv_hal_keyword_callback_t)(void);

/// @brief xr ffv hal state changed callback
/// @details The xr ffv hal state changed callback is used to inform the client of a state transition.
typedef void (*xr_ffv_hal_state_changed_callback_t)(FFVhalState_t oldState, FFVhalState_t newState);

/// @brief xr ffv hal power mode entered callback
/// @details The xr ffv hal power mode entered callback is used to inform the client of a power mode transition.
typedef void (*xr_ffv_hal_power_mode_entered_callback_t)(FFVhalPowerMode_t powerMode);

/// @brief xr ffv hal hardware failure callback
/// @details The xr ffv hal hardware failure callback is used to inform the client of a hardware failure.
typedef void (*xr_ffv_hal_hardware_failed_callback_t)(FFVhalFailureCode_t failureCode);

/// @brief xr ffv hal end-of-command callback
/// @details The xr ffv hal end-of-command callback is used to inform the client of the end of a voice command on the KEYWORD channel.
typedef void (*xr_ffv_hal_end_of_command_callback_t)(int32_t sampleOffset, bool timedOut);

/// @}

#ifdef __cplusplus
}
#endif

#endif /* SRC_XR_FFV_HAL_XR_FFV_HAL_INTERFACE_H_ */