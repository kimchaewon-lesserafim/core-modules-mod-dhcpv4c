/****************************************************************************
**
** SPDX-License-Identifier: BSD-2-Clause-Patent
**
** SPDX-FileCopyrightText: Copyright (c) 2023 SoftAtHome
**
** Redistribution and use in source and binary forms, with or
** without modification, are permitted provided that the following
** conditions are met:
**
** 1. Redistributions of source code must retain the above copyright
** notice, this list of conditions and the following disclaimer.
**
** 2. Redistributions in binary form must reproduce the above
** copyright notice, this list of conditions and the following
** disclaimer in the documentation and/or other materials provided
** with the distribution.
**
** Subject to the terms and conditions of this license, each
** copyright holder and contributor hereby grants to those receiving
** rights under this license a perpetual, worldwide, non-exclusive,
** no-charge, royalty-free, irrevocable (except for failure to
** satisfy the conditions of this license) patent license to make,
** have made, use, offer to sell, sell, import, and otherwise
** transfer this software, where such license applies only to those
** patent claims, already acquired or hereafter acquired, licensable
** by such copyright holder or contributor that are necessarily
** infringed by:
**
** (a) their Contribution(s) (the licensed copyrights of copyright
** holders and non-copyrightable additions of contributors, in
** source or binary form) alone; or
**
** (b) combination of their Contribution(s) with the work of
** authorship to which such Contribution(s) was added by such
** copyright holder or contributor, if, at the time the Contribution
** is added, such addition causes such combination to be necessarily
** infringed. The patent license shall not apply to any other
** combinations which include the Contribution.
**
** Except as expressly stated above, no rights or licenses from any
** copyright holder or contributor is granted under this license,
** whether expressly, by implication, estoppel or otherwise.
**
** DISCLAIMER
**
** THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND
** CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
** INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
** MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
** DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
** CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
** SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
** LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF
** USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
** AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
** LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
** ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
** POSSIBILITY OF SUCH DAMAGE.
**
****************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <errno.h>

#include <debug/sahtrace.h>
#include <debug/sahtrace_macros.h>

#include <amxc/amxc.h>
#include <amxc/amxc_macros.h>
#include <amxp/amxp.h>

#include <amxm/amxm.h>

#include "mod_dhcpv4c.h"

static int dhcpv4c_set_state_start(UNUSED const char* function_name,
                                   UNUSED amxc_var_t* args,
                                   UNUSED amxc_var_t* ret) {
    amxc_var_set(int32_t, ret, 0);
    return 0;
}

static int dhcpv4c_set_state_stop(UNUSED const char* function_name,
                                  UNUSED amxc_var_t* args,
                                  UNUSED amxc_var_t* ret) {
    amxc_var_set(int32_t, ret, 0);
    return 0;
}

static int dummy_func(UNUSED const char* function_name,
                      UNUSED amxc_var_t* args,
                      amxc_var_t* ret) {
    amxc_var_set(int32_t, ret, 0);
    return 0;
}

static int dhcpv4c_renew(UNUSED const char* function_name,
                         UNUSED amxc_var_t* args,
                         UNUSED amxc_var_t* ret) {
    return 0;
}

static int dhcpv4c_release(UNUSED const char* function_name,
                           UNUSED amxc_var_t* args,
                           UNUSED amxc_var_t* ret) {
    return 0;
}

static int dhcpv4c_user_script(UNUSED const char* function_name,
                               UNUSED amxc_var_t* args,
                               UNUSED amxc_var_t* ret) {
    SAH_TRACEZ_INFO(ME, "Mod-dhcpv4c does not support user scripts");
    return 0;
}

static AMXM_CONSTRUCTOR mod_dhcpv4c_start(void) {
    amxm_shared_object_t* so = amxm_so_get_current();
    amxm_module_t* mod = NULL;

    SAH_TRACEZ_INFO(ME, "mod-dhcpv4c start");

    amxm_module_register(&mod, so, MOD_NAME);
    amxm_module_add_function(mod, "dhcpv4c-start", dhcpv4c_set_state_start);
    amxm_module_add_function(mod, "dhcpv4c-stop", dhcpv4c_set_state_stop);
    amxm_module_add_function(mod, "client-change", dummy_func);
    amxm_module_add_function(mod, "update-config", dummy_func);
    amxm_module_add_function(mod, "dhcpv4c-renew", dhcpv4c_renew);
    amxm_module_add_function(mod, "dhcpv4c-release", dhcpv4c_release);
    amxm_module_add_function(mod, "user-script", dhcpv4c_user_script);

    return 0;
}

static AMXM_DESTRUCTOR mod_dhcpv4c_stop(void) {
    SAH_TRACEZ_INFO(ME, "mod-dhcpv4c stop");

    amxp_timers_enable(false);
    return 0;
}
