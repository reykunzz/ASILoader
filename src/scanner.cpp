#include "scanner.h"
#include <dirent.h>
#include <elf.h>
#include <fstream>
#include <string>
#include <vector>
#include <cstdint>
#include <sstream>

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

struct ELFInfo
{
    std::string architecture = "UNKNOWN";
    std::string type = "UNKNOWN";
    std::string soname = "NONE";
    std::vector<std::string> dependencies;
};

static bool ReadAt(
    std::ifstream& file,
    uint64_t offset,
    void* data,
    size_t size,
    uint64_t fileSize)
{
    if (offset > fileSize || size > fileSize - offset)
        return false;

    file.seekg(static_cast<std::streamoff>(offset));
    return static_cast<bool>(
        file.read(static_cast<char*>(data), size)
    );
}

static bool VirtualToFile(
    const std::vector<Elf32_Phdr>& segments,
    uint32_t address,
    uint64_t& offset)
{
    for (const auto& ph : segments)
    {
        if (ph.p_type != PT_LOAD)
            continue;

        uint64_t start = ph.p_vaddr;
        uint64_t end = start + ph.p_filesz;

        if (address >= start && address < end)
        {
            offset = ph.p_offset + (address - start);
            return true;
        }
    }

    return false;
}

static bool ReadString(
    std::ifstream& file,
    uint64_t offset,
    uint64_t limit,
    uint64_t fileSize,
    std::string& result)
{
    if (offset >= fileSize || offset >= limit)
        return false;

    result.clear();

    for (uint64_t i = offset; i < limit && i < fileSize; ++i)
    {
        char c;
        if (!ReadAt(file, i, &c, 1, fileSize))
            return false;

        if (c == '\0')
            return true;

        result += c;
    }

    return false;
}

static std::string InspectELF(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);

    if (!file.is_open())
        return "FILE ACCESS ERROR";

    file.seekg(0, std::ios::end);
    uint64_t fileSize = static_cast<uint64_t>(file.tellg());

    Elf32_Ehdr eh = {};

    if (!ReadAt(file, 0, &eh, sizeof(eh), fileSize))
        return "INVALID ELF HEADER";

    if (eh.e_ident[0] != ELFMAG0 ||
        eh.e_ident[1] != ELFMAG1 ||
        eh.e_ident[2] != ELFMAG2 ||
        eh.e_ident[3] != ELFMAG3)
    {
        if (eh.e_ident[0] == 'M' && eh.e_ident[1] == 'Z')
            return "WINDOWS PE - INCOMPATIBLE";

        return "UNKNOWN FORMAT";
    }

    if (eh.e_ident[EI_CLASS] != ELFCLASS32)
        return "NOT ELF32";

    if (eh.e_ident[EI_DATA] != ELFDATA2LSB)
        return "UNSUPPORTED BYTE ORDER";

    if (eh.e_machine != EM_ARM)
        return "WRONG ARCHITECTURE";

    if (eh.e_type != ET_DYN)
        return "NOT A SHARED LIBRARY";

    if (eh.e_phentsize != sizeof(Elf32_Phdr) ||
        eh.e_phnum == 0)
        return "INVALID PROGRAM HEADER TABLE";

    uint64_t phSize =
        static_cast<uint64_t>(eh.e_phnum) * sizeof(Elf32_Phdr);

    if (eh.e_phoff > fileSize ||
        phSize > fileSize - eh.e_phoff)
        return "PROGRAM HEADER OUT OF BOUNDS";

    std::vector<Elf32_Phdr> segments(eh.e_phnum);

    if (!ReadAt(file, eh.e_phoff, segments.data(),
                phSize, fileSize))
        return "CANNOT READ PROGRAM HEADERS";

    const Elf32_Phdr* dynamic = nullptr;

    for (const auto& ph : segments)
    {
        if (ph.p_type == PT_DYNAMIC)
        {
            dynamic = &ph;
            break;
        }
    }

    if (!dynamic)
        return "NO PT_DYNAMIC";

    if (dynamic->p_offset > fileSize ||
        dynamic->p_filesz > fileSize - dynamic->p_offset)
        return "INVALID DYNAMIC SECTION";

    std::vector<Elf32_Dyn> entries(
        dynamic->p_filesz / sizeof(Elf32_Dyn));

    if (entries.empty())
        return "EMPTY DYNAMIC SECTION";

    if (!ReadAt(file, dynamic->p_offset, entries.data(),
                entries.size() * sizeof(Elf32_Dyn), fileSize))
        return "CANNOT READ DYNAMIC SECTION";

    uint32_t strtabAddress = 0;
    uint32_t strtabSize = 0;
    std::vector<uint32_t> needed;
    uint32_t sonameOffset = UINT32_MAX;

    for (const auto& entry : entries)
    {
        if (entry.d_tag == DT_NULL)
            break;

        switch (entry.d_tag)
        {
            case DT_STRTAB:
                strtabAddress = entry.d_un.d_ptr;
                break;

            case DT_STRSZ:
                strtabSize = entry.d_un.d_val;
                break;

            case DT_NEEDED:
                needed.push_back(entry.d_un.d_val);
                break;

            case DT_SONAME:
                sonameOffset = entry.d_un.d_val;
                break;
        }
    }

    uint64_t strtabOffset = 0;

    if (!strtabAddress ||
        !strtabSize ||
        !VirtualToFile(segments, strtabAddress, strtabOffset) ||
        strtabOffset > fileSize ||
        strtabSize > fileSize - strtabOffset)
        return "INVALID STRING TABLE";

    ELFInfo info;
    info.architecture = "ARM32";
    info.type = "ET_DYN";

    if (sonameOffset != UINT32_MAX)
    {
        if (!ReadString(file, strtabOffset + sonameOffset,
                        strtabOffset + strtabSize,
                        fileSize, info.soname))
            info.soname = "INVALID SONAME";
    }

    for (uint32_t offset : needed)
    {
        std::string dependency;

        if (offset >= strtabSize ||
            !ReadString(file, strtabOffset + offset,
                        strtabOffset + strtabSize,
                        fileSize, dependency))
            dependency = "INVALID DT_NEEDED";

        info.dependencies.push_back(dependency);
    }

    std::ostringstream output;
    output << "Architecture: " << info.architecture << "\n";
    output << "Type: " << info.type << "\n";
    output << "SONAME: " << info.soname << "\n";
    output << "Dependencies:\n";

    if (info.dependencies.empty())
        output << "- NONE\n";

    for (const auto& dep : info.dependencies)
        output << "- " << dep << "\n";

    output << "Dependency inspection completed";

    return output.str();
}


static int ScanFolder(const std::string& folder,
                      const std::string& extension)
{
    DIR* dir = opendir(folder.c_str());

    if (!dir)
    {
        WriteLog("Folder not found: " + folder);
        return 0;
    }

    struct dirent* entry;
    int count = 0;

    while ((entry = readdir(dir)) != nullptr)
    {
        std::string name = entry->d_name;
        if (name == "libASILoader.so") continue;

        if (name.size() < extension.size())
            continue;

        std::string ext = name.substr(name.size() - extension.size());

        for (char& c : ext)
            if (c >= 'A' && c <= 'Z')
                c += 'a' - 'A';

        if (ext != extension)
            continue;

        WriteLog("================================");
        WriteLog("File: " + name);
        WriteLog(InspectELF(folder + "/" + name));
        count++;
    }

    closedir(dir);
    return count;
}

void ScanASI()
{
    const char* base = GetASILoaderPath();

    if (!base || !*base)
    {
        WriteLog("ASI path unavailable");
        return;
    }

    WriteLog("Starting ELF Dependency Inspection");

    int count = 0;
    count += ScanFolder(std::string(base) + "/ASI", ".asi");
    count += ScanFolder(std::string(base), ".so");

    WriteLog("Files inspected: " + std::to_string(count));
    WriteLog("Dependency inspection completed");
}
