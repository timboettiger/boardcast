/* boardcast_strip.r - Boardcast's Control Strip module: the code resource,
   its icon (ID 256, detached at init) and the Finder's bundle */

#include "MacTypes.r"

#include "boardcast_icons.r"

data 'sdev' (256, "Boardcast", locked) {
    $$read("BoardcastStrip")
};

resource 'BNDL' (128) {
    'BcSc', 0, { 'ICN#', { 0, 256 }; 'FREF', { 0, 128 } }
};
resource 'FREF' (128) { 'sdev', 0, "" };
data 'BcSc' (0, "Owner resource") { $"00" };

resource 'vers' (1) {
    0x00, 0x31, release, 0x00, verUS,
    "0.3.1", "0.3.1, (C) 2025 Tim B\0x9Attiger"
};
