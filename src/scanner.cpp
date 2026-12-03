#include "scanner.h"

#include <dirent.h>
#include <elf.h>
#include <fstream>
#include <string>
#include <vector>
#include <cstdint>
#include <android/log.h>

#define TAG "ASILoader"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

extern const char* GetASILoaderPath();

static std::string DetectFormat(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    unsigned char header[20] = {};

    if (!file.read(reinterpret_cast<char*>(header), sizeof(header)))
        return "UNKNOWN/INVALID";

    if (header[0] == 'M' && header[1] == 'Z')
        return "WINDOWS PE - INCOMPATIBLE";

    if (header[0] == 0x7f && header[1] == 'E' &&
        header[2] == 'L' && header[3] == 'F')
    {
        if (header[4] != ELFCLASS32)
            return "ELF NOT 32-BIT";

        if (header[5] != ELFDATA2LSB)
            return "ELF BYTE ORDER UNSUPPORTED";

        uint16_t machine =
            static_cast<uint16_t>(header[18]) |
            (static_cast<uint16_t>(header[19]) << 8);

        if (machine == EM_ARM)
            return "ELF ARM32 - NATIVE CANDIDATE";

        return "ELF WRONG ARCHITECTURE";
    }

    return "UNKNOWN FORMAT";
}

void ScanASI()
{
    const char* base = GetASILoaderPath();

    if (!base || !*base)
    {
        LOGI("ASI directory unavailable");
        return;
    }

    std::string folder = std::string(base) + "/ASI";
    DIR* dir = opendir(folder.c_str());

    if (!dir)
    {
        LOGI("ASI folder not found: %s", folder.c_str());
        return;
    }

    LOGI("Scanning: %s", folder.c_str());

    struct dirent* entry;

    while ((entry = readdir(dir)) != nullptr)
    {
        std::string name = entry->d_name;
        if (name.size() < 4)
            continue;

        std::string ext = name.substr(name.size() - 4);

        for (char& c : ext)
            if (c >= 'A' && c <= 'Z')
                c += 'a' - 'A';

        if (ext != ".asi")
            continue;

        std::string path = folder + "/" + name;
        LOGI("%s -> %s", name.c_str(), DetectFormat(path).c_str());
    }

    closedir(dir);
    LOGI("ASI scan completed");
}
