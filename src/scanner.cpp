#include "scanner.h"
#include <dirent.h>
#include <elf.h>
#include <fstream>
#include <string>
#include <cstdint>

extern const char* GetASILoaderPath();

static void WriteLog(const std::string& message)
{
    const char* base = GetASILoaderPath();
    if (!base || !*base) return;

    std::ofstream log(std::string(base) + "/ASILoader.log", std::ios::app);
    if (log.is_open())
        log << message << std::endl;
}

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
        WriteLog("ASI directory unavailable");
        return;
    }

    std::string folder = std::string(base) + "/ASI";
    DIR* dir = opendir(folder.c_str());

    if (!dir)
    {
        WriteLog("ASI folder not found: " + folder);
        return;
    }

    WriteLog("Scanning: " + folder);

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
        WriteLog(name + " -> " + DetectFormat(path));
    }

    closedir(dir);
    WriteLog("ASI scan completed");
}
