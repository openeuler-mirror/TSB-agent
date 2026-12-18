/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2025. All rights reserved.
 */

#pragma once

#include <cstddef>
#include <cstdint>

// Only the domain description is accessed as a typed object across the C ABI.
struct Description {
    int state = 0;  // 启动，挂起等状态
    char name[255]; // 名称，创建时有hw设置
    char uuid[37];  // 虚拟机的uuid
};

namespace interfac {
constexpr int VM_STOPPED = 0;
constexpr int VM_RUNNING = 1;
constexpr int EXPORT_DIRECTION = 1;
constexpr std::size_t MAX_HOST_ID_SIZE = 32;
constexpr std::size_t MAX_TPCM_ID_SIZE = 32;
constexpr std::size_t DEFAULT_HASH_SIZE = 32;
constexpr std::size_t DEFAULT_PCR_SIZE = 32;
constexpr std::size_t MAX_TRUST_REPORT_APPENDDATA = 50 * 1024;

// Native libinterfac layout, in field order. GetReport uses its extent to clear
// the caller's opaque output buffers without accessing them as a different type.
struct GlobalControlPolicy {
    uint32_t beSize;
    uint32_t beBootMeasureOn;
    uint32_t beProgramMeasureOn;
    uint32_t beDynamicMeasureOn;
    uint32_t beBootControl;
    uint32_t beProgramControl;
    uint32_t beTsbFlag1;
    uint32_t beTsbFlag2;
    uint32_t beTsbFlag3;
    uint32_t beProgramMeasureMode;
    uint32_t beProgramUseCache;
    uint32_t beDmeasureUseCache;
    uint32_t beDmeasureMaxBusyDelay;
    uint32_t beProcessDmeasureRefMode;
    uint32_t beProcessDmeasureMatchMode;
    uint32_t beProcessMeasureMatchMode;
    uint32_t beProcessDmeasureLibMode;
    uint32_t beProcessVerifyLibMode;
    uint32_t beProcessDmeasureSubProcessMode;
    uint32_t beProcessDmeasureOldProcessMode;
    uint32_t beProcessDmeasureInterval;
};

struct TrustReportContent {
    uint64_t beHostReportTime;
    uint64_t beHostStartupTime;
    unsigned char hostId[MAX_HOST_ID_SIZE];
    unsigned char tpcmId[MAX_TPCM_ID_SIZE];
    GlobalControlPolicy globalControlPolicy;
    uint32_t beEval;
    uint32_t beHostIp;
    uint32_t beIllegalProgramLoad;
    uint32_t beIllegalLibLoad;
    uint32_t beIllegalKernelModuleLoad;
    uint32_t beIllegalFileAccess;
    uint32_t beIllegalDeviceAccess;
    uint32_t beIllegalNetworkInreq;
    uint32_t beIllegalNetworkOutreq;
    uint32_t beProcessCodeMeasureFail;
    uint32_t beProcessDataMeasureFail;
    uint32_t beNotifyFail;
    uint32_t beBootMeasureResult;
    uint32_t beBootTimes;
    uint32_t beTpcmTime;
    uint32_t beTpcmReportTime;
    uint32_t beLogNumber;
    unsigned char logHash[DEFAULT_HASH_SIZE];
    unsigned char biosPcr[DEFAULT_PCR_SIZE];
    unsigned char bootLoaderPcr[DEFAULT_PCR_SIZE];
    unsigned char kernelPcr[DEFAULT_PCR_SIZE];
    unsigned char tsbPcr[DEFAULT_PCR_SIZE];
    unsigned char bootPcr[DEFAULT_PCR_SIZE];
    uint64_t beNonce;
};

struct TrustReportLayout {
    TrustReportContent content;
    uint8_t appendData[MAX_TRUST_REPORT_APPENDDATA];
};

} // namespace interfac

extern "C" {
int GetVRoots(int *vtpcmNums, struct Description **vtpcmInfo);

int CreateVRoot(struct Description *vtpcmInfo);

int StartVRoot(char *uuid);

int StopVRoot(char *uuid);

int RemoveVRoot(char *uuid);

int UpdateMeasure(char *uuid, struct MeasureInfo *bios, struct MeasureInfo *shim, struct MeasureInfo *grub,
                  struct MeasureInfo *grubCfg, struct MeasureInfo *kernel, struct MeasureInfo *initrd);

int CheckMeasure(char *uuid, struct MeasureInfo *bios, struct MeasureInfo *shim, struct MeasureInfo *grub,
                 struct MeasureInfo *grubCfg, struct MeasureInfo *kernel, struct MeasureInfo *initrd);

/**
 * 迁移接口
 */
int GetReport(char *pUuid,                         // 物理机的uuid
              char *vUuid,                         // 虚拟机的uuid
              struct trust_report_new *hostreport, // 输出：host report
              struct trust_report_new *vmreport    // 输出：virtual machine report
);

int VerifyTrustReport(char *pUuid,                         // 物理机的uuid
                      char *vUuid,                         // 虚拟机的uuid
                      struct trust_report_new *hostreport, // host report
                      struct trust_report_new *vmreport    // virtual machine report
);

int MigrationGetCert(char *vUuid,   // 虚拟机的uuid
                     char **cert,   // 输出：对 pubkey 签名的证书（BMC可验证）
                     int *certLen,  // 输出：证书长度
                     char **pubkey, // 输出：临时生成的随机密钥对的公钥
                     int *pubkeyLen // 输出：公钥长度
);

int MigrationCheckPeerPk(char *vUuid, // 虚拟机的uuid
                         char *cert,  // peer cert 公钥 (REVIEW: 改成 cert?)
                         char *pk2    // peer 临时生成的随机密钥对的公钥, a.k.a. pubkey
);

int MigrationGetVrootCipher(char *pUuid,
                            char *vUuid,   // 虚拟机的uuid
                            char **cipher, // 输出：加密后的密码资源
                            int *cipherLen // 输出：密文长度
);

int MigrationImportVrootCipher(char *pUuid,
                               char *vUuid,  // 虚拟机的uuid
                               char *cipher, // 加密后的密码资源
                               int cipherLen // 密文长度
);

int MigrationNotify(char *vUuid, // 虚拟机的uuid
                    int status);

// 迁移时目的端调用以导出tcm2密钥，再在源端导入该密钥
int TransDupPub(int type,         // 输入/输入，对应EnDirection中的枚举
                char *vUuid,      // 虚拟机的uuid，仅type=EN_IMPORT时需要
                char **tcm2bOut,  // 导出tcm2秘钥，仅type=EN_EXPORT时需要
                int *tcm2bLenOut, // 导出tcm2秘钥长度，仅type=EN_EXPORT时需要
                char *tcm2bIn,    // 导入tcm2秘钥，仅type=EN_IMPORT时需要
                int tcm2bLenIn    // 导入tcm2秘钥长度，仅type=EN_IMPORT时需要
);
}
