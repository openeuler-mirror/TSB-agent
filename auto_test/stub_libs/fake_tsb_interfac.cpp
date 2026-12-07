/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include <libvirt/libvirt.h>

#include <cstdlib>
#include <cstring>
#include <string_view>

#include "control.h"
#include "interfac_abi.h"

// The caller owns the copy and releases it with free().
static auto DuplicateText(std::string_view text, int &size)
{
    auto copy = strndup(text.data(), text.size());
    size = copy ? static_cast<int>(std::strlen(copy)) : 0;
    return copy;
}

extern "C" {
int GetVRoots(int *count, Description **info)
{
    int rc = control::Call(__func__);
    auto rows = control::Domains(false);
    *count = control::Number("roots", static_cast<int>(rows.size()));
    if (*count < 0) {
        *info = nullptr;
        return -1;
    }
    *info = static_cast<Description *>(std::calloc(*count, sizeof(Description)));
    if (*count > 0 && !*info) {
        return -1;
    }
    if (rows.empty() && *count > 0) {
        rows.push_back(control::DefaultDomain());
    }
    for (int i = 0; i < *count; ++i) {
        const auto &row = rows[i % rows.size()];
        auto &entry = (*info)[i];
        const auto nameLength = row.name.copy(entry.name, sizeof(entry.name) - 1);
        entry.name[nameLength] = '\0';
        const auto uuidLength = row.id.copy(entry.uuid, sizeof(entry.uuid) - 1);
        entry.uuid[uuidLength] = '\0';
        entry.state = row.state == VIR_DOMAIN_RUNNING ? interfac::VM_RUNNING : interfac::VM_STOPPED;
    }
    return rc;
}

int CreateVRoot(Description *vm)
{
    return control::Call(__func__, vm->uuid);
}

int StartVRoot(char *uuid)
{
    return control::Call(__func__, uuid);
}

int StopVRoot(char *uuid)
{
    return control::Call(__func__, uuid);
}

int RemoveVRoot(char *uuid)
{
    return control::Call(__func__, uuid);
}

int GetReport(char *, char *, trust_report_new *host, trust_report_new *vm)
{
    std::memset(host, 0, sizeof(interfac::TrustReportLayout));
    std::memset(vm, 0, sizeof(interfac::TrustReportLayout));
    return control::Call(__func__);
}

int VerifyTrustReport(char *, char *, trust_report_new *, trust_report_new *)
{
    return control::Call(__func__);
}

int MigrationGetCert(char *, char **cert, int *certLen, char **key, int *keyLen)
{
    *cert = DuplicateText("certificate", *certLen);
    *key = DuplicateText("key", *keyLen);
    return control::Call(__func__);
}

int MigrationCheckPeerPk(char *, char *, char *)
{
    return control::Call(__func__);
}

int MigrationGetVrootCipher(char *, char *, char **cipher, int *len)
{
    *cipher = DuplicateText("cipher", *len);
    return control::Call(__func__);
}

int MigrationImportVrootCipher(char *, char *, char *, int)
{
    return control::Call(__func__);
}

int MigrationNotify(char *uuid, int status)
{
    return control::Call(__func__, std::string(uuid) + " " + std::to_string(status));
}

int TransDupPub(int direction, char *, char **out, int *len, char *, int)
{
    if (direction == interfac::EXPORT_DIRECTION) {
        *out = DuplicateText("tcm2", *len);
    }
    return control::Call(__func__);
}

int UpdateMeasure(char *, MeasureInfo *, MeasureInfo *, MeasureInfo *, MeasureInfo *, MeasureInfo *, MeasureInfo *)
{
    return control::Call(__func__);
}

int CheckMeasure(char *, MeasureInfo *, MeasureInfo *, MeasureInfo *, MeasureInfo *, MeasureInfo *, MeasureInfo *)
{
    return control::Call(__func__);
}
}
