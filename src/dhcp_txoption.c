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

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "debug/sahtrace.h"
#include "debug/sahtrace_macros.h"
#include <amxc/amxc_macros.h>

#include "mod_dhcpv4c.h"
#include "dhcp_util.h"
#include "dhcp_txoption.h"
#include "dhcp_options.h"

static unsigned char* convert_byte_string_to_bytes(const char* buf, int* len) {
    const char* cp = NULL;
    int l = 0;
    unsigned char* result = NULL;
    char tmp_buf[3];
    memset(tmp_buf, '\0', 3);

    when_null(buf, exit);
    when_true_trace(strlen(buf) % 2 != 0, exit, ERROR, "Option data length must be a multiple of 2");

    result = calloc(1, (strlen(buf) / 2));
    when_null(result, exit);

    for(cp = buf; *cp != '\0'; cp += 2) {
        strncpy(tmp_buf, cp, 2);
        result[l] = strtol(tmp_buf, NULL, 16);
        l++;
    }

    if(len != NULL) {
        *len = l;
    }

exit:
    return result;
}

static void txoption_llist_clean(amxc_llist_it_t* it) {
    txoption_t* txo = amxc_container_of(it, txoption_t, it);
    txoption_delete(&txo);
}

txoption_t* txoption_create(unsigned char option) {
    txoption_t* o = calloc(1, sizeof(txoption_t));
    when_null_trace(o, exit, ERROR, "Failed to allocate txoption");

    SAH_TRACEZ_INFO(ME, "Create new TxOption[%d]", option);

    amxc_llist_it_init(&o->it);
    o->option = option_get(option);

exit:
    return o;
}

void txoption_delete(txoption_t** option) {
    when_null(option, exit);
    when_null(*option, exit);

    SAH_TRACEZ_INFO(ME, "Delete TxOption entry");

    amxc_llist_it_take(&((*option)->it));

    (*option)->data.len = 0;
    free((*option)->data.value_ptr);
    (*option)->data.value_ptr = NULL;

    free(*option);
    *option = NULL;

exit:
    return;
}

void txoption_delete_list(amxc_llist_t* option_list) {
    when_null(option_list, exit);
    SAH_TRACEZ_INFO(ME, "Delete TxOption list");

    amxc_llist_clean(option_list, txoption_llist_clean);

exit:
    return;
}

bool txoption_add_to_list(amxc_llist_t* option_list, txoption_t* option) {
    int ret = -1;

    when_null(option_list, exit);
    when_null(option, exit);

    ret = amxc_llist_append(option_list, &option->it);

exit:
    return ret == 0;
}

bool txoption_set_raw_data(txoption_t* option, unsigned char* value, int len) {
    bool ret = true;
    when_null_trace(option, exit, ERROR, "Option pointer is NULL");

    if(value == NULL) {
        SAH_TRACEZ_INFO(ME, "Reset option data.");
        option->data.len = 0;
        if(option->data.value_ptr != NULL) {
            free(option->data.value_ptr);
            option->data.value_ptr = NULL;
        }
        goto exit;
    }

    if(option->data.value_ptr != NULL) {
        if((len == option->data.len) && (memcmp((char*) value, option->data.value_ptr, len) == 0)) {
            SAH_TRACEZ_INFO(ME, "Option data is not changed");
            ret = false;
            goto exit;
        }
        SAH_TRACEZ_INFO(ME, "Option data is changed");
        free(option->data.value_ptr);
    }
    SAH_TRACEZ_INFO(ME, "Option data copy value len[%d]", len);
    option->data.value_ptr = calloc(1, len);
    memcpy(option->data.value_ptr, (char*) value, len);
    option->data.len = len;

exit:
    return ret;
}

bool txoption_set_data(txoption_t* option, const char* value) {
    bool ret = true;
    int len = 0;
    unsigned char* datastr = NULL;
    when_null_trace(option, exit, ERROR, "Option pointer is NULL");

    if(str_empty(value)) {
        SAH_TRACEZ_INFO(ME, "Reset TxOption data");
        option->data.len = 0;
        free(option->data.value_ptr);
        option->data.value_ptr = NULL;
        goto exit;
    }

    datastr = convert_byte_string_to_bytes(value, &len);
    if(datastr == NULL) {
        SAH_TRACEZ_INFO(ME, "Mapping to hex string failed");
        ret = false;
        goto exit;
    }

    if(option->data.value_ptr != NULL) {
        if(memcmp(datastr, option->data.value_ptr, (len < option->data.len) ? option->data.len : len) == 0) {
            free(datastr);
            goto exit;
        }
        SAH_TRACEZ_INFO(ME, "Option Data is changed");
        free(option->data.value_ptr);
    }
    option->data.value_ptr = datastr;
    option->data.len = len;

exit:
    return ret;
}

bool txoption_set_ipv4_address(txoption_t* option, uint32_t addr) {
    bool ret = true;
    when_null_trace(option, exit, ERROR, "Option pointer is NULL");

    if(option->data.value_ptr != NULL) {
        if(memcmp((char*) &addr, option->data.value_ptr, 4) == 0) {
            SAH_TRACEZ_INFO(ME, "IP address is not changed");
            goto exit;
        }
        SAH_TRACEZ_INFO(ME, "IP address is changed");
    } else {
        SAH_TRACEZ_INFO(ME, "create new IP address");
        option->data.value_ptr = calloc(1, 4);
        when_null_trace(option->data.value_ptr, exit, ERROR, "Failed to allocate value ptr");
    }
    memcpy(option->data.value_ptr, (char*) &addr, 4);
    option->data.len = 4;

exit:
    return ret;
}

txoption_t* txoption_find_option_id(amxc_llist_t* option_list, unsigned char optionId) {
    const common_option_t* option = option_get(optionId);
    return txoption_find_option(option_list, option);
}

txoption_t* txoption_find_option(amxc_llist_t* option_list, const common_option_t* option) {
    txoption_t* txo = NULL;
    when_null(option_list, exit);
    when_null(option, exit);

    amxc_llist_iterate(it, option_list) {
        txo = amxc_llist_it_get_data(it, txoption_t, it);
        if(txo->option == option) {
            SAH_TRACEZ_INFO(ME, "Found Option[0x%x]", option->code);
            break;
        }
    }

exit:
    return txo;
}

bool txoption_write_option(dhcp_packet_t* packet, unsigned char** poption, txoption_t* option) {
    when_null(packet, exit);
    when_null(option, exit);

    when_true_trace(!option->enable || option->option == NULL, exit, INFO, "Option is not enabled");

    write_optionraw(packet, poption, option->option->code, option->data.value_ptr, option->data.len);

exit:
    return true;
}

void txoption_reset_option(txoption_t* option) {
    if(option != NULL) {
        option->enable = false;
    }
}

option_policy_t string_to_option_policy(const char* policy) {
    if(policy != NULL) {
        if(strcmp(policy, "requested") == 0) {
            return policy_requested;
        } else if(strcmp(policy, "always") == 0) {
            return policy_always;
        }
    }
    return policy_always;
}

