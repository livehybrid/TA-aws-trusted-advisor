"""ucc-gen build hook (ucc-gen calls cleanup_output_files() after the build).

Points the add-on's settings endpoint at bin/ucc_settings_list_handler.py,
which wraps the generated <restRoot>_rh_settings.py and fixes the one-request
settings list (splunktaucclib answers it with 500 "name=None"; see that file).

ucc-gen hard-codes the default handler for the settings endpoint, so
globalConfig.json cannot select another one. Only the handlerfile line of
[admin_external:<restRoot>_settings] is changed; the rest of restmap.conf stays
as ucc-gen generated it. The build fails if the stanza or either handler file
is missing, rather than shipping the unfixed endpoint quietly.

Also swaps the vendored urllib3 for a fixed 2.x. splunktaucclib 8.2.0 declares
urllib3<2, which pins 1.26.20 and its open high severity advisories (fixed in
2.8.0), but never imports it. pip cannot be told to ignore that one cap, so the
library is replaced after ucc-gen has installed everything else. Drop
replace_urllib3() once splunktaucclib allows urllib3 2.
"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HANDLER = "ucc_settings_list_handler.py"
URLLIB3 = "urllib3>=2.8.1,<3"


def replace_urllib3(lib):
    for old in glob.glob(os.path.join(lib, "urllib3")) + glob.glob(os.path.join(lib, "urllib3-*.dist-info")):
        shutil.rmtree(old)
    subprocess.run([sys.executable, "-m", "pip", "install", "--no-deps", "--no-compile", "--only-binary", ":all:",
                    "--target", lib, URLLIB3], check=True)
    found = [os.path.basename(p) for p in glob.glob(os.path.join(lib, "urllib3-*.dist-info"))]
    if len(found) != 1 or not found[0].startswith("urllib3-2."):
        raise SystemExit("additional_packaging: expected one urllib3 2.x in lib/, found %s" % found)
    print("additional_packaging: vendored %s" % found[0][: -len(".dist-info")])


def cleanup_output_files(output_directory, ta_name):
    app = os.path.join(output_directory, ta_name)
    replace_urllib3(os.path.join(app, "lib"))
    gc_path = os.path.join(app, "appserver", "static", "js", "build", "globalConfig.json")
    with open(gc_path) as f:
        rest_root = json.load(f)["meta"]["restRoot"]

    for name in (HANDLER, "%s_rh_settings.py" % rest_root):
        if not os.path.isfile(os.path.join(app, "bin", name)):
            raise SystemExit("additional_packaging: bin/%s missing from the build" % name)

    restmap = os.path.join(app, "default", "restmap.conf")
    with open(restmap) as f:
        lines = f.read().splitlines(True)

    stanza = "[admin_external:%s_settings]" % rest_root
    in_stanza = False
    patched = False
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("["):
            in_stanza = stripped == stanza
            continue
        if in_stanza and re.match(r"handlerfile\s*=", stripped):
            lines[i] = "handlerfile = %s\n" % HANDLER
            patched = True
    if not patched:
        raise SystemExit("additional_packaging: no handlerfile in %s of %s" % (stanza, restmap))

    with open(restmap, "w") as f:
        f.writelines(lines)
    print("additional_packaging: %s handlerfile -> %s" % (stanza, HANDLER))
