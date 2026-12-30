import os
import re


def Read(path):
    try:
        with open(path, "rb") as f:
            return f.read().strip()
    except:
        return b"None"


def ReadText(path):
    # what the guest or a tool printed need not be UTF-8
    return Read(path).decode(errors="replace")


results = {}

SCRATCH_DIR = ""
DELIMITER = "XXXX"

for i in range(3):
    if os.path.exists("../" * i + "firmae.config"):
        SCRATCH_DIR = "../" * i + "scratch"

for roots, dirs, files in os.walk(SCRATCH_DIR):
    for iid in dirs:
        # .locks and .slots belong to the pipeline, images have numbers
        if not (iid.isascii() and iid.isdigit()):
            continue
        path = os.path.join(SCRATCH_DIR, iid)
        brand = ReadText(os.path.join(path, "brand"))
        name = ReadText(os.path.join(path, "name"))
        arch = ReadText(os.path.join(path, "architecture"))
        ip = ReadText(os.path.join(path, "ip"))
        ping = ReadText(os.path.join(path, "ping"))
        web = ReadText(os.path.join(path, "web"))

        rce_data = Read(os.path.join(path, "qemu.final.serial.log"))
        rces = re.findall(rb": echo (b33f\w+)", rce_data)
        if rces:
            rces = list(map(lambda x: x.decode(), rces))

        info_data = ReadText(os.path.join(path, "analysis_log", "rsf"))
        infos = re.findall(r"(b33f\w+)", info_data)
        rces.extend(infos)
        if rces:
            rces = sorted(set(rces))
            rces = ",".join(rces)
        else:
            rces = "None"

        results[int(iid)] = DELIMITER.join(
            [iid, brand, name, arch, ip, ping, web, rces]
        )
    break

titles = DELIMITER.join(
    ["Number", "Brand", "Name", "Arch", "IP", "Ping", "Web", "Vuln"]
)

outfile = open("result.txt", "w", encoding="utf-8")
outfile.write(titles + "\n")
for i in sorted(results):
    outfile.write(results[i] + "\n")

outfile.close()
