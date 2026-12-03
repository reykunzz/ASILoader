#include <string>
#include <mod/amlmod.h>
#include <mod/logger.h>

#include "src/scanner.h"

MYMOD(asiloader.android, ASILoader, 0.1, ReyyXSA)

static std::string g_asiPath;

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
    logger->Info("AML Mods Path: %s", path);
    logger->Info("ASI Loader initialized");
    ScanASI();
}
