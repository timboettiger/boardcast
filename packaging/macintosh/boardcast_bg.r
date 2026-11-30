/* boardcast_bg.r - resources of Boardcast Background (background-only app) */

#include "Processes.r"
#include "MacTypes.r"

#include "boardcast_icons.r"

resource 'BNDL' (128) {
    'BcSb', 0, { 'ICN#', { 0, 128 }; 'FREF', { 0, 128 } }
};
resource 'FREF' (128) { 'APPL', 0, "" };
data 'BcSb' (0, "Owner resource") { $"00" };

resource 'vers' (1) {
    0x00, 0x40, release, 0x00, verUS,
    "0.4.0", "0.4.0, (C) 2025 Tim B\0x9Attiger"
};

/* No window, no menu: only in the background; quit by Apple Event. */
resource 'SIZE' (-1) {
    reserved,
    acceptSuspendResumeEvents,
    reserved,
    canBackground,
    doesActivateOnFGSwitch,
    onlyBackground,
    dontGetFrontClicks,
    ignoreChildDiedEvents,
    is32BitCompatible,
    isHighLevelEventAware,
    onlyLocalHLEvents,
    notStationeryAware,
    dontUseTextEditServices,
    reserved,
    reserved,
    reserved,
    2560 * 1024,
    1024 * 1024
};
