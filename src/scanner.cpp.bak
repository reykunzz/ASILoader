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
    {
        log << message << std::endl;
        log.flush();
    }
}

static std::string DetectFormat(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);

    if (!file.is_open())
        return "FILE ACCESS ERROR";

    Elf32_Ehdr header = {};

    if (!file.read(reinterpret_cast<char*>(&header), sizeof(header)))
        return "INVALID ELF HEADER";

    if (header.e_ident[0] == 'M' && header.e_ident[1] == 'Z')
        return "WINDOWS PE - INCOMPATIBLE";

    if (header.e_ident[EI_MAG0] != ELFMAG0 ||
        header.e_ident[EI_MAG1] != ELFMAG1 ||
        header.e_ident[EI_MAG2] != ELFMAG2 ||
        header.e_ident[EI_MAG3] != ELFMAG3)
        return "UNKNOWN FORMAT";

    if (header.e_ident[EI_CLASS] != ELFCLASS32)
        return "NOT ELF32";

    if (header.e_ident[EI_DATA] != ELFDATA2LSB)
        return "UNSUPPORTED BYTE ORDER";

    if (header.e_machine != EM_ARM)
        return "WRONG ARCHITECTURE";

    if (header.e_version != EV_CURRENT)
        return "INVALID ELF VERSION";

    if (header.e_type != ET_DYN)
        return "NOT A SHARED LIBRARY";

    return "ELF ARM32 ET_DYN - CANDIDATE";
}

void ScanASI()
{
    const char* base = GetASILoaderPath();

    if (!base || !*base)
    {
        WriteLog("ASI path unavailable");
        return;
    }

    std::string folder = std::string(base) + "/ASI";
    DIR* dir = opendir(folder.c_str());

    if (!dir)
    {
        WriteLog("ASI folder not found: " + folder);
        return;
    }

    WriteLog("Starting ELF inspection: " + folder);

    struct dirent* entry;
    int count = 0;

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
        count++;
    }

    closedir(dir);

    WriteLog("Files inspected: " + std::to_string(count));
    WriteLog("ELF inspection completed");
}
