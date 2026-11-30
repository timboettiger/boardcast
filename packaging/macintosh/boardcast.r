/* boardcast.r - resources of Boardcast for classic Mac OS (the app with a window) */

#include "Dialogs.r"
#include "Processes.r"
#include "MacTypes.r"

/* The icon (made by icon/make_icon.py) and the Finder's bundle */
#include "boardcast_icons.r"

resource 'BNDL' (128) {
    'BcSt', 0, { 'ICN#', { 0, 128 }; 'FREF', { 0, 128 } }
};
resource 'FREF' (128) { 'APPL', 0, "" };
data 'BcSt' (0, "Owner resource") { $"00" };

/* File > Connect to Hub... */
resource 'DLOG' (128) {
    { 0, 0, 134, 340 },
    dBoxProc, visible, noGoAway, 0, 128, "", centerMainScreen
};

resource 'DITL' (128) {
    {
        { 102, 248, 122, 328 }, Button { enabled, "Connect" };
        { 102, 156, 122, 236 }, Button { enabled, "Cancel" };
        { 10, 12, 58, 328 },  StaticText { disabled,
            "Hub address as IP:port (e.g. 192.168.1.10:33654). "
            "Leave it empty to find a hub automatically." };
        { 68, 15, 84, 325 },  EditText { enabled, "" };
    }
};

/* About */
resource 'ALRT' (129) {
    { 0, 0, 110, 340 }, 129,
    { OK, visible, silent; OK, visible, silent; OK, visible, silent; OK, visible, silent },
    centerMainScreen
};

resource 'DITL' (129) {
    {
        { 78, 248, 98, 328 }, Button { enabled, "OK" };
        { 10, 70, 70, 328 },  StaticText { disabled,
            "Boardcast ^0\rUniversal clipboard for classic Mac OS.\r"
            "(C) 2025 Tim B\0x9Attiger, MIT License" };
        { 10, 20, 42, 52 },   Icon { disabled, 1 };
    }
};

/* Errors */
resource 'ALRT' (130) {
    { 0, 0, 100, 340 }, 130,
    { OK, visible, sound1; OK, visible, sound1; OK, visible, sound1; OK, visible, sound1 },
    centerMainScreen
};

resource 'DITL' (130) {
    {
        { 68, 248, 88, 328 }, Button { enabled, "OK" };
        { 10, 70, 58, 328 },  StaticText { disabled, "^0" };
    }
};

resource 'vers' (1) {
    0x00, 0x40, release, 0x00, verUS,
    "0.4.0", "0.4.0, (C) 2025 Tim B\0x9Attiger"
};

/* Runs in the background, gets suspend/resume events (MultiFinder) and the
   Finder's quit Apple Event at shutdown. */
resource 'SIZE' (-1) {
    reserved,
    acceptSuspendResumeEvents,
    reserved,
    canBackground,
    doesActivateOnFGSwitch,
    backgroundAndForeground,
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
