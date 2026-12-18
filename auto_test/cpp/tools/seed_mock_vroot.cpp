#include "interfac_abi.h"

#include <cstring>
#include <iostream>

int main(int argc, char **argv)
{
    constexpr int argCount = 3;
    constexpr int uuidArg = 2;
    constexpr int usageError = 2;
    Description vm{};
    if (argc != argCount || std::strlen(argv[1]) >= sizeof(vm.name) ||
        std::strlen(argv[uuidArg]) != sizeof(vm.uuid) - 1) {
        std::cerr << "Usage: seed_mock_vroot VM_NAME VM_UUID\n";
        return usageError;
    }
    std::strcpy(vm.name, argv[1]);
    std::strcpy(vm.uuid, argv[uuidArg]);
    if (CreateVRoot(&vm) != 0 || StartVRoot(vm.uuid) != 0 || StopVRoot(vm.uuid) != 0) {
        std::cerr << "Could not initialize a previously started mock VRoot\n";
        return 1;
    }
}
