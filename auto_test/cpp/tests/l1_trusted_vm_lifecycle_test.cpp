/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 */

#include "fixture.h"

#include <climits>
#include <iomanip>
#include <libvirt/libvirt.h>

#include <algorithm>
#include <iterator>
#include <map>
#include <stdexcept>
#include <tuple>

using Row = std::tuple<std::string, std::string, int>;

namespace {
constexpr int UUID_SUFFIX_WIDTH = 12;
constexpr int VM_INDEX_WIDTH = 2;
constexpr unsigned GUEST_XML_INDEX = 700;
constexpr size_t OVERSIZED_NAME_LENGTH = 201;
constexpr int VM_CAPACITY = 32;
constexpr int VALID_CONNECTION_COUNT = 2;
constexpr int SOURCE_AND_DESTINATION = 2;
constexpr unsigned UNDEFINE_NVRAM = 1u << 2;
constexpr unsigned UNDEFINE_KEEP_NVRAM = 1u << 3;
constexpr unsigned MIGRATE_SOURCE = 1u << 4;
constexpr unsigned LIST_ACTIVE = 1u;
constexpr unsigned LIST_INACTIVE = 2u;
constexpr int ROTATION_MIN = 1 * 1024 * 1024;
constexpr int ROTATION_DEFAULT = 20 * 1024 * 1024;
constexpr int ROTATION_MAX = 500 * 1024 * 1024;

std::string EncodeRows(const std::vector<Row> &rows)
{
    std::ostringstream output;
    for (const auto &[name, uuid, state] : rows) {
        output << name << ' ' << uuid << ' ' << state << '\n';
    }
    return output.str();
}

std::string IndexedUuid(unsigned index)
{
    std::ostringstream value;
    value << "00000000-0000-4000-8000-" << std::hex << std::setw(UUID_SUFFIX_WIDTH) << std::setfill('0') << index;
    return value.str();
}

std::string IndexedName(unsigned index)
{
    std::ostringstream value;
    value << "vm-" << std::setw(VM_INDEX_WIDTH) << std::setfill('0') << index;
    return value.str();
}

std::map<std::string, std::pair<std::string, int>> ListRows(const Result &result)
{
    std::map<std::string, std::pair<std::string, int>> rows;
    std::istringstream input(result.out);
    std::string uuid;
    std::string name;
    int state;
    while (input >> uuid >> name >> state) {
        rows.emplace(uuid, std::make_pair(name, state));
    }
    return rows;
}

class ScopedFileGateRelease {
public:
    explicit ScopedFileGateRelease(FileGate &gate) : gate_(gate)
    {}

    ScopedFileGateRelease(const ScopedFileGateRelease &) = delete;
    ScopedFileGateRelease &operator=(const ScopedFileGateRelease &) = delete;

    ~ScopedFileGateRelease()
    {
        gate_.Release();
    }

private:
    FileGate &gate_;
};

class GuestArtifacts {
public:
    GuestArtifacts(const fs::path &work, const std::string &name)
        : xml_(fs::path("/etc/libvirt/qemu") / fs::path(name + ".xml")), loader_(work / (name + ".loader")),
          disk_(work / (name + ".qcow2"))
    {
        const fs::path qemuDir = "/etc/libvirt/qemu";
        if (fs::is_symlink(qemuDir)) {
            throw std::runtime_error("refusing to write guest XML through a symlinked /etc/libvirt/qemu");
        }
        if (!fs::exists(qemuDir)) {
            createdLibvirt_ = !fs::exists(qemuDir.parent_path());
            fs::create_directories(qemuDir);
            createdQemu_ = true;
        }
        writeFile(loader_, "stub loader image\n");
        writeFile(disk_, "stub qcow2 image\n");
        std::ostringstream xml;
        xml << "<domain type='kvm'><name>" << name << "</name><uuid>" << IndexedUuid(GUEST_XML_INDEX) << "</uuid>"
            << "<memory unit='KiB'>1024</memory><currentMemory unit='KiB'>1024</currentMemory><vcpu>1</vcpu>"
            << "<os><type>hvm</type><loader>" << loader_.string() << "</loader></os>"
            << "<devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='"
            << disk_.string() << "'/><target dev='vda' bus='virtio'/></disk></devices></domain>";
        writeFile(xml_, xml.str());
    }

    GuestArtifacts(const GuestArtifacts &) = delete;
    GuestArtifacts &operator=(const GuestArtifacts &) = delete;

    ~GuestArtifacts()
    {
        std::error_code ec;
        fs::remove(xml_, ec);
        fs::remove(loader_, ec);
        fs::remove(disk_, ec);
        if (createdQemu_) {
            fs::remove(xml_.parent_path(), ec);
        }
        if (createdLibvirt_) {
            fs::remove(xml_.parent_path().parent_path(), ec);
        }
    }

private:
    fs::path xml_;
    fs::path loader_;
    fs::path disk_;
    bool createdQemu_ = false;
    bool createdLibvirt_ = false;
};
} // namespace

class StubbedTrustedVmLifecycleTest : public StubbedFixture {
protected:
    std::string Installer() const
    {
        return (env.paths->build / "stub_libs/fake_virt_install").string();
    }

    void SetRows(const std::vector<Row> &rows)
    {
        const auto encoded = EncodeRows(rows);
        ctl.Set("source.domains", encoded);
        ctl.Set("tsb.domains", encoded);
    }

    void SetSourceRows(const std::vector<Row> &rows)
    {
        ctl.Set("source.domains", EncodeRows(rows));
    }

    Result create(const std::string &name, bool equals = false)
    {
        Args args{"create-ext", "conn:qemu:///system", Installer()};
        args.push_back(equals ? "--name=" + name : "--name");
        if (!equals) {
            args.push_back(name);
        }
        return api(args);
    }

    Result mutateApi(const std::string &command, const std::string &mode, const std::string &name,
                     const std::string &flags = "0", const std::string &only = "0")
    {
        return api({command, mode, name, flags, only});
    }

    Result listApi(const std::string &mode, unsigned flags, bool printErrors = false)
    {
        return api({"list-ext", mode, std::to_string(flags), printErrors ? "1" : "0"});
    }

    Result migrateApi(const std::string &name, const std::string &flags = std::to_string(MIGRATE_SOURCE),
                      const std::string &mode = "conn:qemu:///system", const std::string &destination = DEST_URI)
    {
        return api({"migrate-ext", mode, name, destination, flags});
    }

    void migrationPreflightFailure(const Result &result)
    {
        EXPECT_EQ(result.code, 1) << result;
        EXPECT_TRUE(contains(result.out, "FAILED_BEFORE_EFFECT")) << result;
        EXPECT_TRUE(contains(result.out, "manualCheckRequired=0")) << result;
    }
};

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_03)
{
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"a", "--name"}, {"a", "--name="}, {std::string(200, 'x'), "--name"},
        {std::string(200, 'y'), "--name="}};
    unsigned index = 1;
    for (const auto &[name, option] : cases) {
        SCOPED_TRACE("name length " + std::to_string(name.size()) + " via " + option);
        const auto uuid = IndexedUuid(index++);
        SetRows({Row{name, uuid, VIR_DOMAIN_SHUTOFF}});
        auto result = create(name, option.back() == '=');
        EXPECT_EQ(result.code, 0) << result;
        EXPECT_EQ(ctl.Count("virt-install"), static_cast<int>(index - 1));
        EXPECT_EQ(ctl.Count("CreateVRoot"), static_cast<int>(index - 1));
    }
    Args roots;
    for (const auto &event : ctl.Events()) {
        if (event.rfind("CreateVRoot ", 0) == 0) {
            roots.push_back(event.substr(std::string("CreateVRoot ").size()));
        }
    }
    EXPECT_EQ(roots, (Args{IndexedUuid(1), IndexedUuid(2), IndexedUuid(3), IndexedUuid(4)}));
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_04)
{
    SetRows({Row{"existing", IndexedUuid(1), VIR_DOMAIN_SHUTOFF}});
    EXPECT_EQ(api({"create-ext", "conn:qemu:///system", Installer(), "--name", "EMPTY"}).code, 1);
    EXPECT_EQ(api({"create-ext", "conn:qemu:///system", Installer()}).code, 1);
    const std::string oversizedName(OVERSIZED_NAME_LENGTH, 'z');
    EXPECT_EQ(api({"create-ext", "conn:qemu:///system", Installer(), "--name", oversizedName}).code, 1);
    EXPECT_EQ(ctl.Count("virt-install"), 0);
    EXPECT_EQ(ctl.Count("CreateVRoot"), 0);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_06)
{
    SetRows({Row{"capacity-probe", IndexedUuid(1), VIR_DOMAIN_SHUTOFF}});
    ctl.Set("roots", VM_CAPACITY);
    auto result = create("capacity-probe");
    EXPECT_EQ(result.code, 1) << result;
    EXPECT_EQ(ctl.Count("virt-install"), 0);
    EXPECT_EQ(ctl.Count("CreateVRoot"), 0);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_15)
{
    SetRows({Row{"undefine-ok", IndexedUuid(1), VIR_DOMAIN_SHUTOFF}});
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "undefine-ok").code, 0);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///session", "undefine-ok").code, 0);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), VALID_CONNECTION_COUNT);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), VALID_CONNECTION_COUNT);
    EXPECT_TRUE(contains(ctl.Events().back(), "RemoveVRoot " + IndexedUuid(1)));
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_16)
{
    SetRows({Row{"undefine-invalid-conn", IndexedUuid(1), VIR_DOMAIN_SHUTOFF}});
    EXPECT_EQ(mutateApi("undefine-ext", "null", "undefine-invalid-conn").code, 1);
    EXPECT_EQ(mutateApi("undefine-ext", "unconn", "undefine-invalid-conn").code, 1);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///bad", "undefine-invalid-conn").code, 1);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 0);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_17)
{
    SetRows({Row{"undefine-flags", IndexedUuid(1), VIR_DOMAIN_SHUTOFF}});
    constexpr unsigned validFlags[] = {0u, UNDEFINE_NVRAM, UNDEFINE_KEEP_NVRAM};
    for (unsigned flags : validFlags) {
        EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "undefine-flags", std::to_string(flags)).code,
                  0);
    }
    for (const auto &flags : {"1", "12", "0xFF", "-1"}) {
        EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "undefine-flags", flags).code, 1) << flags;
    }
    EXPECT_EQ(ctl.Count("virDomainLookupByName"), std::size(validFlags));
    EXPECT_EQ(ctl.Count("GetVRoots"), 0);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), std::size(validFlags));
    EXPECT_EQ(ctl.Count("RemoveVRoot"), std::size(validFlags));
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_20)
{
    const auto present = IndexedUuid(1);
    SetRows({Row{"undefine-running", present, VIR_DOMAIN_RUNNING},
             Row{"undefine-shutoff", IndexedUuid(2), VIR_DOMAIN_SHUTOFF}});
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "").code, 1);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", std::string(OVERSIZED_NAME_LENGTH, 'n')).code, 1);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "not-present").code, 1);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "undefine-running").code, 1);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "short-uuid", "0", "1").code, 1);
    constexpr int missingUuidIndex = 99;
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", IndexedUuid(missingUuidIndex), "0", "1").code, 1);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 0);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_22)
{
    const auto uuid = IndexedUuid(22);
    SetRows({Row{"undefine-order", uuid, VIR_DOMAIN_SHUTOFF}});
    ctl.Set("record_undefine_uuid", 1);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "undefine-order").code, 0);
    const auto events = ctl.Events();
    const auto undefine = std::find(events.begin(), events.end(), "virDomainUndefineFlags source");
    const auto exactUuid = std::find(events.begin(), events.end(), "virDomainUndefineFlags.uuid " + uuid);
    const auto remove = std::find(events.begin(), events.end(), "RemoveVRoot " + uuid);
    ASSERT_NE(undefine, events.end());
    ASSERT_NE(exactUuid, events.end());
    ASSERT_NE(remove, events.end());
    EXPECT_LT(undefine, exactUuid);
    EXPECT_LT(exactUuid, remove);
    constexpr int removeVrootError = 9;
    ctl.Set("RemoveVRoot.rc", removeVrootError);
    auto failedCleanup = mutateApi("undefine-ext", "conn:qemu:///system", "undefine-order");
    EXPECT_EQ(failedCleanup.code, 1) << failedCleanup;
    constexpr int undefineAttempts = 2;
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), undefineAttempts);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), undefineAttempts);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_27)
{
    const std::string name = "lifecycle-start-27";
    SetRows({Row{name, IndexedUuid(27), VIR_DOMAIN_SHUTOFF}});
    GuestArtifacts guest(env.work, name);
    EXPECT_EQ(mutateApi("start-ext", "null", name).code, 1);
    EXPECT_EQ(mutateApi("start-ext", "unconn", name).code, 1);
    EXPECT_EQ(ctl.Count("StartVRoot"), 0);
    auto result = mutateApi("start-ext", "conn:qemu:///system", name);
    EXPECT_EQ(result.code, 0) << result;
    EXPECT_EQ(ctl.Count("StartVRoot"), 1);
    EXPECT_EQ(ctl.Count("CheckMeasure"), 1);
    EXPECT_EQ(ctl.Count("virDomainCreateWithFlags"), 1);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_28)
{
    const std::string name = "lifecycle-start-flags-28";
    SetRows({Row{name, IndexedUuid(28), VIR_DOMAIN_SHUTOFF}});
    GuestArtifacts guest(env.work, name);
    auto invalid = mutateApi("start-ext", "conn:qemu:///system", name, "1");
    EXPECT_EQ(invalid.code, 1) << invalid;
    EXPECT_EQ(ctl.Count("StartVRoot"), 0);
    EXPECT_EQ(ctl.Count("virDomainCreateWithFlags"), 0);
    EXPECT_EQ(mutateApi("start-ext", "conn:qemu:///system", name, "0").code, 0);
    EXPECT_EQ(ctl.Count("StartVRoot"), 1);
    EXPECT_EQ(ctl.Count("CheckMeasure"), 1);
    EXPECT_EQ(ctl.Count("virDomainCreateWithFlags"), 1);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_33)
{
    const std::string name = "lifecycle-start-session-33";
    SetRows({Row{name, IndexedUuid(33), VIR_DOMAIN_SHUTOFF}});
    GuestArtifacts guest(env.work, name);
    for (const auto &flags : {"-1", "1"}) {
        EXPECT_EQ(mutateApi("start-ext", "conn:qemu:///session", name, flags).code, 1) << flags;
        EXPECT_EQ(mutateApi("destroy-ext", "conn:qemu:///session", name, flags).code, 1) << flags;
    }
    EXPECT_EQ(ctl.Count("StartVRoot"), 0);
    EXPECT_EQ(ctl.Count("virDomainCreateWithFlags"), 0);
    EXPECT_EQ(ctl.Count("virDomainDestroyFlags"), 0);
    EXPECT_EQ(mutateApi("start-ext", "conn:qemu:///session", name, "0").code, 0);
    EXPECT_EQ(mutateApi("destroy-ext", "conn:qemu:///session", name, "0").code, 0);
    EXPECT_EQ(ctl.Count("StartVRoot"), 1);
    EXPECT_EQ(ctl.Count("CheckMeasure"), 1);
    EXPECT_EQ(ctl.Count("virDomainCreateWithFlags"), 1);
    EXPECT_EQ(ctl.Count("virDomainDestroyFlags"), 1);
    EXPECT_EQ(ctl.Count("StopVRoot"), 1);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_32)
{
    constexpr unsigned destroyVmIndex = 32;
    const auto uuid = IndexedUuid(destroyVmIndex);
    SetRows({Row{"destroy-valid", uuid, VIR_DOMAIN_RUNNING}});
    EXPECT_EQ(mutateApi("destroy-ext", "null", "destroy-valid").code, 1);
    EXPECT_EQ(mutateApi("destroy-ext", "unconn", "destroy-valid").code, 1);
    EXPECT_EQ(ctl.Count("virDomainDestroyFlags"), 0);
    EXPECT_EQ(ctl.Count("StopVRoot"), 0);
    EXPECT_EQ(mutateApi("destroy-ext", "conn:qemu:///system", "destroy-valid").code, 0);
    EXPECT_EQ(mutateApi("destroy-ext", "conn:qemu:///session", "destroy-valid").code, 0);
    EXPECT_EQ(ctl.Count("virDomainDestroyFlags"), VALID_CONNECTION_COUNT);
    EXPECT_EQ(ctl.Count("StopVRoot"), VALID_CONNECTION_COUNT);
    EXPECT_TRUE(contains(ctl.Events().back(), "StopVRoot " + uuid));
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_07)
{
    EXPECT_EQ(listApi("null", LIST_ACTIVE).code, 1);
    EXPECT_EQ(listApi("unconn", LIST_ACTIVE).code, 1);
    SetRows({Row{"list-valid", IndexedUuid(7), VIR_DOMAIN_SHUTOFF}});
    auto result = listApi("conn:qemu:///system", LIST_ACTIVE | LIST_INACTIVE);
    EXPECT_EQ(result.code, 0) << result;
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_08)
{
    SetRows({Row{"list-flags", IndexedUuid(8), VIR_DOMAIN_SHUTOFF}});
    for (const auto &flags : {"0", "4", "0xFF", "-1"}) {
        EXPECT_EQ(api({"list-ext", "conn:qemu:///system", flags, "0"}).code, 1) << flags;
    }
    for (unsigned flags : {LIST_ACTIVE, LIST_INACTIVE, LIST_ACTIVE | LIST_INACTIVE}) {
        auto result = listApi("conn:qemu:///system", flags);
        EXPECT_EQ(result.code, 0) << result;
    }
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_09)
{
    const auto uuid = IndexedUuid(9);
    SetRows({Row{"TestVirtrust-query", uuid, VIR_DOMAIN_SHUTOFF}});
    auto result = listApi("conn:qemu:///system", LIST_ACTIVE | LIST_INACTIVE);
    ASSERT_EQ(result.code, 0) << result;
    EXPECT_EQ(ListRows(result), (std::map<std::string, std::pair<std::string, int>>{
                                     {uuid, {"TestVirtrust-query", VIR_DOMAIN_SHUTOFF}}}));
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_11_1)
{
    const auto uuid = IndexedUuid(111);
    SetSourceRows({});
    ctl.Set("tsb.domains", EncodeRows({Row{"TestVirtrust1", uuid, VIR_DOMAIN_SHUTOFF}}));
    auto quiet = listApi("conn:qemu:///system", LIST_ACTIVE | LIST_INACTIVE, false);
    EXPECT_EQ(quiet.code, 0) << quiet;
    EXPECT_TRUE(quiet.err.empty()) << quiet;
    EXPECT_TRUE(ListRows(quiet).empty());
    EXPECT_FALSE(contains(quiet.err, "TestVirtrust1"));

    auto diagnostic = listApi("conn:qemu:///system", LIST_ACTIVE | LIST_INACTIVE, true);
    EXPECT_EQ(diagnostic.code, 0) << diagnostic;
    EXPECT_TRUE(contains(diagnostic.err, "TestVirtrust1")) << diagnostic;
    EXPECT_TRUE(contains(diagnostic.err, "[tsb, libvirt]=")) << diagnostic;
    EXPECT_TRUE(ListRows(diagnostic).empty());

    auto cliResult = cli({"-c", "qemu:///system", "list", "-a"});
    EXPECT_EQ(cliResult.code, 0) << cliResult;
    EXPECT_TRUE(contains(cliResult.err, "TestVirtrust1")) << cliResult;
    EXPECT_TRUE(contains(cliResult.err, "[tsb, libvirt]=")) << cliResult;
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_11_2)
{
    const auto uuid = IndexedUuid(112);
    SetRows({Row{"TestVirtrust", uuid, VIR_DOMAIN_SHUTOFF}});
    auto apiResult = listApi("conn:qemu:///system", LIST_ACTIVE | LIST_INACTIVE);
    ASSERT_EQ(apiResult.code, 0) << apiResult;
    EXPECT_TRUE(apiResult.err.empty()) << apiResult;
    ASSERT_EQ(ListRows(apiResult).size(), 1u);
    const std::pair<std::string, int> expectedRow{"TestVirtrust", VIR_DOMAIN_SHUTOFF};
    EXPECT_EQ(ListRows(apiResult).at(uuid), expectedRow);

    auto cliResult = cli({"-c", "qemu:///system", "list", "-a"});
    EXPECT_EQ(cliResult.code, 0) << cliResult;
    EXPECT_TRUE(cliResult.err.empty()) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "Id")) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "Name")) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "State")) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "-----")) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "TestVirtrust")) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "shut off")) << cliResult;
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_35)
{
    const std::string firstName = "concurrent-create-a";
    const std::string secondName = "concurrent-create-b";
    SetRows({Row{firstName, IndexedUuid(35), VIR_DOMAIN_SHUTOFF},
             Row{secondName, IndexedUuid(36), VIR_DOMAIN_SHUTOFF}});
    FileGate firstCreate(ctl, "CreateVRoot.1");
    auto first = std::async(std::launch::async, [this, firstName] { return create(firstName); });
    ScopedFileGateRelease releaseFirstCreate(firstCreate);
    ASSERT_TRUE(ctl.Reached("CreateVRoot", 1));
    EXPECT_TRUE(available(admission, LOCK_SH));
    EXPECT_FALSE(available(admission));
    auto second = std::async(std::launch::async, [this, secondName] { return create(secondName); });
    EXPECT_EQ(second.wait_for(50ms), std::future_status::timeout);
    EXPECT_EQ(ctl.Count("virt-install"), 1);
    firstCreate.Release();
    EXPECT_EQ(first.get().code, 0);
    EXPECT_EQ(second.get().code, 0);
    constexpr int concurrentCreates = 2;
    EXPECT_EQ(ctl.Count("virt-install"), concurrentCreates);
    EXPECT_EQ(ctl.Count("CreateVRoot"), concurrentCreates);

    const std::string migrating = "concurrent-migrate-a";
    const std::string creating = "concurrent-migrate-b";
    SetRows({Row{migrating, IndexedUuid(37), VIR_DOMAIN_SHUTOFF},
             Row{creating, IndexedUuid(38), VIR_DOMAIN_SHUTOFF}});
    auto gate = std::make_shared<ReplyGate>();
    source();
    peer->on(Stage::PREPARE, [gate](int, const Message &, Message &) {
        return gate->Block() ? grpc::Status::OK : grpc::Status(grpc::DEADLINE_EXCEEDED, "prepare gate timed out");
    });
    auto migration = std::async(std::launch::async, [this, migrating] { return migrateApi(migrating); });
    {
        ScopedReplyGateRelease release(*gate);
        ASSERT_TRUE(gate->Reached());
        EXPECT_FALSE(available(admission));
        EXPECT_FALSE(available(admission, LOCK_SH));
        auto busyCreate = create(creating);
        EXPECT_EQ(busyCreate.code, BUSY_EXIT_CODE) << busyCreate;
        EXPECT_EQ(ctl.Count("virt-install"), concurrentCreates);
    }
    success(migration.get());
    peer->on(Stage::PREPARE, {});
    EXPECT_EQ(create(creating).code, 0);
    constexpr int totalCreates = concurrentCreates + 1;
    EXPECT_EQ(ctl.Count("virt-install"), totalCreates);
    EXPECT_EQ(ctl.Count("CreateVRoot"), totalCreates);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_46)
{
    source();
    auto result = migrateApi("test");
    success(result);
    EXPECT_EQ(peer->sequence(), (std::vector<Stage>{Stage::PREPARE, Stage::EXCHANGE, Stage::START, Stage::DATA,
                                                     Stage::FINISH}));
    EXPECT_EQ(ctl.Count("virDomainMigrate3"), 1);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), 1);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 1);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_47)
{
    SetRows({});
    source();
    auto result = migrateApi("missing-vm");
    migrationPreflightFailure(result);
    EXPECT_TRUE(contains(result.out, "PREFLIGHT")) << result;
    EXPECT_TRUE(peer->sequence().empty());
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_48)
{
    ctl.Set("remove_source_on_undefine", 1);
    source();
    success(migrateApi("test"));
    EXPECT_TRUE(fs::is_empty(env.work / "source.domains") || readFile(env.work / "source.domains").empty());
    const auto peerCalls = peer->sequence().size();
    auto second = migrateApi("test");
    migrationPreflightFailure(second);
    EXPECT_EQ(peer->sequence().size(), peerCalls);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_49)
{
    source();
    for (const auto &mode : {"null", "unconn", "conn:", "conn:qemu+tls://127.0.0.2/system"}) {
        auto result = migrateApi("test", std::to_string(MIGRATE_SOURCE), mode);
        migrationPreflightFailure(result);
        EXPECT_TRUE(peer->sequence().empty());
    }
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_50)
{
    source();
    const Args invalidUris = {"", "qemu+tcp://127.0.0.2/system", "http://127.0.0.2/system",
                              "qemu+tls://migration.example/system", "qemu+tls://256.1.1.1/system",
                              "qemu+tls://127.0.0.2:0/system", "qemu+tls://127.0.0.2:65536/system",
                              "qemu+tls://127.0.0.2/system?mode=offline", "qemu+tls://127.0.0.2/system#part",
                              "qemu+tls://127.0.0.2/session"};
    for (const auto &uri : invalidUris) {
        SCOPED_TRACE(uri);
        auto result = migrateApi("test", std::to_string(MIGRATE_SOURCE), "conn:qemu:///system", uri);
        migrationPreflightFailure(result);
    }
    EXPECT_TRUE(peer->sequence().empty());
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_51)
{
    source();
    for (const auto &flags : {"0", "1", "17", "-1"}) {
        auto result = migrateApi("test", flags);
        migrationPreflightFailure(result);
    }
    EXPECT_TRUE(peer->sequence().empty());
    success(migrateApi("test", std::to_string(MIGRATE_SOURCE)));
    EXPECT_EQ(peer->sequence().size(), 5u);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_53)
{
    const auto uuid = IndexedUuid(53);
    SetRows({Row{"running-migration", uuid, VIR_DOMAIN_RUNNING}});
    source();
    auto result = migrateApi("running-migration");
    migrationPreflightFailure(result);
    EXPECT_TRUE(peer->sequence().empty());
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_55)
{
    const auto uuid = IndexedUuid(55);
    SetRows({Row{"shared-storage-vm", uuid, VIR_DOMAIN_SHUTOFF}});
    ctl.Set("destination.domains", "");
    source();
    ctl.Set("shared_storage", 1);
    auto result = migrateApi("shared-storage-vm");
    EXPECT_EQ(result.code, 1) << result;
    EXPECT_TRUE(contains(result.out, "LIBVIRT_TRANSFER")) << result;
    EXPECT_TRUE(contains(result.out, "MIGRATE_LIBVIRT")) << result;
    EXPECT_TRUE(contains(result.out, "origin=LIBVIRT")) << result;
    EXPECT_EQ(ctl.Count("virDomainMigrate3"), 1);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 0);
    EXPECT_EQ(readFile(env.work / "source.domains"),
              EncodeRows({Row{"shared-storage-vm", uuid, VIR_DOMAIN_SHUTOFF}}));
    const auto finish = peer->requests(Stage::FINISH);
    ASSERT_EQ(finish.size(), 1u);
    wire::MigrateResultRequest failureNotify;
    ASSERT_TRUE(failureNotify.ParseFromString(finish.front()));
    EXPECT_NE(failureNotify.result(), 0u);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_57)
{
    std::vector<Row> rows;
    for (unsigned i = 1; i <= VM_CAPACITY; ++i) {
        rows.emplace_back(IndexedName(i), IndexedUuid(i), VIR_DOMAIN_SHUTOFF);
    }
    SetRows(rows);
    source();
    for (unsigned i = 1; i <= VM_CAPACITY; ++i) {
        SCOPED_TRACE(IndexedName(i));
        auto result = migrateApi(IndexedName(i));
        ASSERT_NO_FATAL_FAILURE(success(result));
    }
    EXPECT_EQ(ctl.Count("virDomainMigrate3"), VM_CAPACITY);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), VM_CAPACITY);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), VM_CAPACITY);
    EXPECT_EQ(peer->requests(Stage::PREPARE).size(), VM_CAPACITY);
    EXPECT_EQ(peer->requests(Stage::FINISH).size(), VM_CAPACITY);
    constexpr int stagesPerVm = 5;
    EXPECT_EQ(peer->sequence().size(), VM_CAPACITY * stagesPerVm);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_59)
{
    const std::string name = "migrated-lifecycle";
    const auto uuid = IndexedUuid(59);
    SetRows({Row{name, uuid, VIR_DOMAIN_SHUTOFF}});
    source();
    success(migrateApi(name));

    SetRows({Row{name, uuid, VIR_DOMAIN_SHUTOFF}}); // Represent the migrated VM on its destination node.
    GuestArtifacts guest(env.work, name);
    auto listed = listApi("conn:qemu:///system", LIST_ACTIVE | LIST_INACTIVE);
    ASSERT_EQ(listed.code, 0) << listed;
    EXPECT_EQ(ListRows(listed).at(uuid).first, name);
    EXPECT_EQ(mutateApi("start-ext", "conn:qemu:///system", name).code, 0);
    EXPECT_EQ(mutateApi("destroy-ext", "conn:qemu:///system", name).code, 0);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", name).code, 0);
    EXPECT_EQ(ctl.Count("StartVRoot"), 1);
    EXPECT_EQ(ctl.Count("CheckMeasure"), 1);
    EXPECT_EQ(ctl.Count("virDomainCreateWithFlags"), 1);
    EXPECT_EQ(ctl.Count("virDomainDestroyFlags"), 1);
    EXPECT_EQ(ctl.Count("StopVRoot"), 1);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), SOURCE_AND_DESTINATION);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), SOURCE_AND_DESTINATION);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_61)
{
    const std::string name = "migrated-measure-failure";
    const auto uuid = IndexedUuid(61);
    SetRows({Row{name, uuid, VIR_DOMAIN_SHUTOFF}});
    source();
    success(migrateApi(name));
    SetRows({Row{name, uuid, VIR_DOMAIN_SHUTOFF}});
    GuestArtifacts guest(env.work, name);
    constexpr int measurementError = 6;
    ctl.Set("CheckMeasure.rc", measurementError);
    auto start = mutateApi("start-ext", "conn:qemu:///system", name);
    EXPECT_EQ(start.code, 1) << start;
    EXPECT_EQ(ctl.Count("StartVRoot"), 1);
    EXPECT_EQ(ctl.Count("CheckMeasure"), 1);
    EXPECT_EQ(ctl.Count("StopVRoot"), 1);
    EXPECT_EQ(ctl.Count("virDomainCreateWithFlags"), 0);
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", name).code, 0);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), SOURCE_AND_DESTINATION);
    EXPECT_EQ(ctl.Count("RemoveVRoot"), SOURCE_AND_DESTINATION);
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_66)
{
    const auto sourceUuid = IndexedUuid(66);
    const auto destinationUuid = IndexedUuid(67);
    SetRows({Row{"user1", sourceUuid, VIR_DOMAIN_SHUTOFF}});
    ctl.Set("destination.domains", EncodeRows({Row{"user1", destinationUuid, VIR_DOMAIN_SHUTOFF}}));
    ctl.Set("reject_dest_duplicate", 1);
    source();
    auto result = migrateApi("user1");
    EXPECT_EQ(result.code, 1) << result;
    EXPECT_TRUE(contains(result.out, "LIBVIRT_TRANSFER")) << result;
    EXPECT_TRUE(contains(result.out, "MIGRATE_LIBVIRT")) << result;
    EXPECT_EQ(ctl.Count("RemoveVRoot"), 0);
    EXPECT_EQ(ctl.Count("virDomainUndefineFlags"), 0);
    EXPECT_EQ(ctl.Count("virDomainMigrate3"), 1);
    EXPECT_EQ(readFile(env.work / "source.domains"), EncodeRows({Row{"user1", sourceUuid, VIR_DOMAIN_SHUTOFF}}));
    EXPECT_EQ(readFile(env.work / "destination.domains"),
              EncodeRows({Row{"user1", destinationUuid, VIR_DOMAIN_SHUTOFF}}));
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_67)
{
    auto stdoutMode = api({"init-log", "NULL", std::to_string(ROTATION_DEFAULT), "20"});
    EXPECT_EQ(stdoutMode.code, 0) << stdoutMode;
    EXPECT_TRUE(contains(stdoutMode.out, "rc=0")) << stdoutMode;

    const auto valid = env.work / "valid-init-log.log";
    auto good = api({"init-log", valid.string(), std::to_string(ROTATION_DEFAULT), "20"});
    EXPECT_EQ(good.code, 0) << good;
    ASSERT_TRUE(fs::exists(valid));
    EXPECT_TRUE(contains(readFile(valid), "init-log probe"));

    const Args invalidPaths = {"", "relative.log", (env.work / "../bad.log").string(),
                               (env.work / "./bad.log").string(), (env.work / "no-such-dir/a.log").string(),
                               "LONG:" + std::to_string(PATH_MAX + 1)};
    for (const auto &path : invalidPaths) {
        auto result = api({"init-log", path, std::to_string(ROTATION_DEFAULT), "20"});
        EXPECT_EQ(result.code, 1) << path << "\n" << result;
    }
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_68)
{
    for (int size : {ROTATION_MIN, ROTATION_DEFAULT, ROTATION_MAX}) {
        const auto path = (env.work / ("rotation-size-" + std::to_string(size) + ".log")).string();
        auto result = api({"init-log", path, std::to_string(size), "20"});
        EXPECT_EQ(result.code, 0) << result;
    }
    for (int size : {0, -1, ROTATION_MIN - 1, ROTATION_MAX + 1}) {
        const auto path = (env.work / ("invalid-size-" + std::to_string(size) + ".log")).string();
        auto result = api({"init-log", path, std::to_string(size), "20"});
        EXPECT_EQ(result.code, 1) << result;
    }
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_69)
{
    for (int count : {1, 20, 64}) {
        const auto path = (env.work / ("rotation-count-" + std::to_string(count) + ".log")).string();
        auto result = api({"init-log", path, std::to_string(ROTATION_DEFAULT), std::to_string(count)});
        EXPECT_EQ(result.code, 0) << result;
    }
    for (int count : {0, -1, 65}) {
        const auto path = (env.work / ("invalid-count-" + std::to_string(count) + ".log")).string();
        auto result = api({"init-log", path, std::to_string(ROTATION_DEFAULT), std::to_string(count)});
        EXPECT_EQ(result.code, 1) << result;
    }
}

TEST_F(StubbedTrustedVmLifecycleTest, Trusted_VM_lifecycle_Management_29)
{
    const auto runningUuid = IndexedUuid(29);
    const auto stoppedUuid = IndexedUuid(30);
    SetRows({Row{"environment-running", runningUuid, VIR_DOMAIN_RUNNING},
             Row{"environment-stopped", stoppedUuid, VIR_DOMAIN_SHUTOFF}});

    auto active = listApi("conn:qemu:///system", LIST_ACTIVE);
    ASSERT_EQ(active.code, 0) << active;
    EXPECT_EQ(ListRows(active), (std::map<std::string, std::pair<std::string, int>>{
                                     {runningUuid, {"environment-running", VIR_DOMAIN_RUNNING}}}));
    auto inactive = listApi("conn:qemu:///system", LIST_INACTIVE);
    ASSERT_EQ(inactive.code, 0) << inactive;
    EXPECT_EQ(ListRows(inactive), (std::map<std::string, std::pair<std::string, int>>{
                                       {stoppedUuid, {"environment-stopped", VIR_DOMAIN_SHUTOFF}}}));
    auto all = listApi("conn:qemu:///system", LIST_ACTIVE | LIST_INACTIVE);
    ASSERT_EQ(all.code, 0) << all;
    EXPECT_EQ(ListRows(all).size(), 2u);
    EXPECT_EQ(ListRows(all).at(runningUuid).second, VIR_DOMAIN_RUNNING);
    EXPECT_EQ(ListRows(all).at(stoppedUuid).second, VIR_DOMAIN_SHUTOFF);

    auto cliResult = cli({"-c", "qemu:///system", "list", "-a"});
    EXPECT_EQ(cliResult.code, 0) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "environment-running")) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "running")) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "environment-stopped")) << cliResult;
    EXPECT_TRUE(contains(cliResult.out, "shut off")) << cliResult;
    EXPECT_EQ(mutateApi("undefine-ext", "conn:qemu:///system", "environment-running").code, 1);
    EXPECT_EQ(mutateApi("destroy-ext", "conn:qemu:///system", "environment-running").code, 0);
}
