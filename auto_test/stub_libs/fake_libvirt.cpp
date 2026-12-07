/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>

#include <cstdlib>
#include <cstring>
#include <string_view>

#include "control.h"

// Handles remember which node owns a definition, independently of the session.
struct _virConnect {
    bool remote;
};

struct _virDomain {
    bool remote;
    control::Domain row;
};

extern "C" {
virConnectPtr virConnectOpen(const char *uri)
{
    if (!uri) {
        return nullptr;
    }
    if (control::Call(__func__, uri) || std::strstr(uri, "bad")) {
        return nullptr;
    }
    return new _virConnect{std::strstr(uri, "+tls") != nullptr};
}

int virConnectClose(virConnectPtr conn)
{
    delete conn;
    return 0;
}

virDomainPtr virDomainLookupByName(virConnectPtr conn, const char *name)
{
    if (!conn || !name) {
        return nullptr;
    }
    if (control::Call(__func__, name)) {
        return nullptr;
    }
    for (const auto &row : control::Domains(conn->remote)) {
        if (row.name == name) {
            return new _virDomain{conn->remote, row};
        }
    }
    return nullptr;
}

int virDomainFree(virDomainPtr dom)
{
    delete dom;
    return 0;
}

int virConnectListAllDomains(virConnectPtr conn, virDomainPtr **out, unsigned int)
{
    if (!conn || control::Call(__func__)) {
        return -1;
    }
    auto rows = control::Domains(conn->remote);
    if (!out) {
        return static_cast<int>(rows.size());
    }
    *out = static_cast<virDomainPtr *>(std::calloc(rows.size() + 1, sizeof(virDomainPtr)));
    if (!*out) {
        return -1;
    }
    for (size_t i = 0; i < rows.size(); ++i) {
        (*out)[i] = new _virDomain{conn->remote, rows[i]};
    }
    return static_cast<int>(rows.size());
}

int virConnectNumOfDomains(virConnectPtr)
{
    return 0;
}

unsigned virDomainGetID(virDomainPtr)
{
    return static_cast<unsigned>(-1);
}

const char *virDomainGetName(virDomainPtr dom)
{
    return dom ? dom->row.name.c_str() : nullptr;
}

int virDomainGetInfo(virDomainPtr dom, virDomainInfoPtr info)
{
    if (!dom || !info) {
        return -1;
    }
    int rc = control::Call(__func__);
    *info = {};
    auto count = control::Number("virDomainGetInfo.count");
    info->state = control::Number("state." + std::to_string(count), dom->row.state);
    return rc;
}

int virDomainGetUUIDString(virDomainPtr dom, char *out)
{
    if (!dom || !out) {
        return -1;
    }
    const std::string_view id = dom->remote && control::Number("wrong_uuid")
                                    ? "00000000-1234-1234-1234-123456789abc" : dom->row.id.c_str();
    auto length = id.copy(out, VIR_UUID_STRING_BUFLEN - 1);
    out[length] = '\0';
    return 0;
}

int virDomainCreateWithFlags(virDomainPtr dom, unsigned)
{
    return dom ? control::Call(__func__) : -1;
}

int virDomainShutdownFlags(virDomainPtr dom, unsigned)
{
    return dom ? control::Call(__func__) : -1;
}

int virDomainDestroyFlags(virDomainPtr dom, unsigned)
{
    return dom ? control::Call(__func__) : -1;
}

int virDomainUndefineFlags(virDomainPtr dom, unsigned)
{
    if (!dom) {
        return -1;
    }
    return control::Call(__func__, dom->remote ? "destination" : "source");
}

void virSetErrorFunc(void *, virErrorFunc)
{}

virDomainPtr virDomainMigrate3(virDomainPtr dom, virConnectPtr conn, virTypedParameterPtr params, unsigned nparams,
                               unsigned)
{
    if (!dom || !conn || (nparams && !params)) {
        return nullptr;
    }
    return control::Call(__func__) ? nullptr : new _virDomain{true, dom->row};
}
}
