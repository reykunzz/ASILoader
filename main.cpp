#include <string>
#include <fstream>
#include <mod/amlmod.h>
#include <mod/logger.h>
#include "src/scanner.h"

MYMOD(asiloader.android, ASILoader, 0.1, ReyyXSA)

static std::string g_asiPath;

void WriteASILog(const std::string& message)
{
    std::ofstream log(g_asiPath + "/ASILoader.log", std::ios::app);
    if (log.is_open())
        log << message << std::endl;
}

const char* GetASILoaderPath()
{
    return g_asiPath.c_str();
}

ON_MOD_LOAD()
{
    logger->SetTag("ASI Loader");

    if (!aml)
    {
        logger->Error("AML interface unavailable");
        return;
    }

    const char* path = aml->GetInternalModsPath();

    if (!path || !*path)
    {
        logger->Error("AML mods path unavailable");
        return;
    }

    g_asiPath = path;

    WriteASILog("================================");
    WriteASILog("ASI Loader initialized");
    WriteASILog("AML Mods Path: " + g_asiPath);

    logger->Info("ASI Loader initialized");
    ScanASI();
}
