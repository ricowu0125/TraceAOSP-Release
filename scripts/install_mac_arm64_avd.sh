#!/usr/bin/env bash
# Install a packaged TraceAOSP Android 11 ARM64 archive onto an Apple Silicon Mac (M1/M2/M3/M4),
# automatically applying Apple Silicon 64-bit-only compatibility fixes for android-11.0.0_r25 builds:
#   1. Upgrades package.xml to SDK sys-img2/03 schema (fixes cmdline-tools 20+ avdmanager NPE).
#   2. Replaces broken r25 prebuilt 5.4.47 kernel/modules (missing nf_conntrack_destroy) with
#      Google's official Android 11 API 30 5.4.86-android11-2 kernel + matching modules (~15 MB via HTTP Range).
#   3. Replaces 32-bit-dependent r25 vendor partition (which fails ENOEXEC on M1-M4 due to no AArch32 EL0)
#      with official API 30 64-bit-only vendor partition (~19 MB via HTTP Range) while keeping TraceAOSP's
#      100% original system partition (trace_mcpd, linker, ART, BoringSSL, stealth CA, plat_sepolicy)
#      and unencrypted /data fstab.ranchu; init compiles SELinux policy via secilc on boot.
#   4. Sets 64-bit-only ABI properties (ro.product.cpu.abilist32=) so boringssl_self_test32 is skipped.
#   5. Updates advancedFeatures.ini (RefCountPipe, HostComposition, GLDirectMem, Vulkan) so SurfaceFlinger
#      and screencap/device_screenshot work cleanly under Apple Metal/MoltenVK.
#   6. Creates and tunes the TraceAOSP_ARM64 AVD (4 GB RAM, host GPU, host keyboard).
#
# Usage: ./scripts/install_mac_arm64_avd.sh [path/to/traceaosp-android11-arm64-mac.tar.gz] [avd_name]
set -euo pipefail

ARCHIVE="${1:-$HOME/Downloads/traceaosp-android11-arm64-mac.tar.gz}"
AVD_NAME="${2:-TraceAOSP_ARM64}"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}"
IMG_PARENT="$SDK_ROOT/system-images/android-30/default"
IMG_DIR="$IMG_PARENT/arm64-v8a"
AVDMANAGER="$SDK_ROOT/cmdline-tools/latest/bin/avdmanager"
OFFICIAL_R30_ZIP="https://dl.google.com/android/repository/sys-img/android/arm64-v8a-30_r02.zip"

if [[ ! -f "$ARCHIVE" ]]; then
  echo "ERROR: Archive not found: $ARCHIVE"
  echo "Download traceaosp-android11-arm64-mac.tar.gz from GitHub Releases first."
  exit 1
fi
if [[ ! -x "$AVDMANAGER" ]]; then
  echo "ERROR: avdmanager not found at $AVDMANAGER"
  echo "Install Android SDK cmdline-tools, emulator, and platform-tools first."
  exit 1
fi

echo "[1/5] Extracting $ARCHIVE -> $IMG_DIR ..."
mkdir -p "$IMG_PARENT"
rm -rf "$IMG_DIR"
tar -xzf "$ARCHIVE" -C "$IMG_PARENT/"

echo "[2/5] Writing Android SDK cmdline-tools 20+ compatible package.xml (sys-img2/03) ..."
cat > "$IMG_DIR/package.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ns2:repository xmlns:ns2="http://schemas.android.com/repository/android/common/02"
                xmlns:ns3="http://schemas.android.com/sdk/android/repo/sys-img2/03">
  <localPackage path="system-images;android-30;default;arm64-v8a" obsolete="false">
    <type-details xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="ns3:sysImgDetailsType">
      <api-level>30</api-level>
      <base-extension>true</base-extension>
      <tag>
        <id>default</id>
        <display>Default Android System Image</display>
      </tag>
      <abi>arm64-v8a</abi>
    </type-details>
    <revision><major>1</major></revision>
    <display-name>TraceAOSP Android 11 ARM64 System Image</display-name>
  </localPackage>
</ns2:repository>
EOF

echo "[3/5] Checking & applying Apple Silicon (arm64-only) kernel/vendor/ABI compatibility fixes ..."
IMG_DIR="$IMG_DIR" OFFICIAL_R30_ZIP="$OFFICIAL_R30_ZIP" python3 - <<'PY'
import gzip, io, os, shutil, struct, subprocess, tempfile, urllib.request, zipfile

img_dir = os.environ["IMG_DIR"]
url = os.environ["OFFICIAL_R30_ZIP"]

kpath = os.path.join(img_dir, "kernel-ranchu")
rpath = os.path.join(img_dir, "ramdisk.img")
spath = os.path.join(img_dir, "system.img")
bpath = os.path.join(img_dir, "build.prop")
apath = os.path.join(img_dir, "advancedFeatures.ini")

kraw = open(kpath, "rb").read()
kdecomp = gzip.decompress(kraw) if kraw[:2] == b"\x1f\x8b" else kraw
need_kernel = (kdecomp.count(b"nf_conntrack_destroy") == 0)

bp_txt = open(bpath, "r", encoding="utf-8", errors="ignore").read()
need_64only = ("ro.product.cpu.abilist32=armeabi" in bp_txt)

print(f"  Detected: need_kernel_fix={need_kernel}, need_64bit_only_vendor_fix={need_64only}")
if not need_kernel and not need_64only:
    print("  Image is already Apple Silicon 64-bit-only compatible; skipping patch.")
    raise SystemExit(0)

class RemoteZipFile(io.RawIOBase):
    def __init__(self, u):
        self.url = u
        with urllib.request.urlopen(urllib.request.Request(u, method="HEAD"), timeout=20) as r:
            self.size = int(r.headers["Content-Length"])
        self.pos = 0
    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos
    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET: self.pos = offset
        elif whence == io.SEEK_CUR: self.pos += offset
        elif whence == io.SEEK_END: self.pos = self.size + offset
        return self.pos
    def read(self, n=-1):
        if n < 0: n = self.size - self.pos
        if n == 0 or self.pos >= self.size: return b""
        end = min(self.pos + n - 1, self.size - 1)
        req = urllib.request.Request(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
        self.pos += len(data)
        return data

zf = zipfile.ZipFile(RemoteZipFile(url))

if need_kernel:
    print("  Fetching official Android 11 API 30 kernel-ranchu (5.4.86) + ramdisk modules (~15 MB)...")
    off_k = zf.read("arm64-v8a/kernel-ranchu")
    off_r = zf.read("arm64-v8a/ramdisk.img")
    orig_r = open(rpath, "rb").read()

    def split_gz(buf):
        offs, p = [], 0
        while True:
            i = buf.find(b"\x1f\x8b\x08", p)
            if i == -1: break
            offs.append(i); p = i + 1
        assert len(offs) >= 2, f"Expected 2-member ramdisk.img, got {offs}"
        return buf[:offs[1]], buf[offs[1]:]

    p1_orig, p2_orig = split_gz(orig_r)
    _, p2_off = split_gz(off_r)

    with tempfile.TemporaryDirectory() as d_orig, tempfile.TemporaryDirectory() as d_off:
        subprocess.run(["cpio", "-idmu"], input=gzip.decompress(p2_orig), cwd=d_orig, check=True, stderr=subprocess.DEVNULL)
        subprocess.run(["cpio", "-idmu"], input=gzip.decompress(p2_off), cwd=d_off, check=True, stderr=subprocess.DEVNULL)
        # Keep TraceAOSP's original unencrypted fstab.ranchu
        for rel in ("fstab.ranchu", "first_stage_ramdisk/fstab.ranchu"):
            src, dst = os.path.join(d_orig, rel), os.path.join(d_off, rel)
            if os.path.exists(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
        files = []
        for root, _, fnames in os.walk(d_off):
            rel_root = os.path.relpath(root, d_off)
            if rel_root != ".":
                files.append(rel_root)
            for fn in sorted(fnames):
                files.append(os.path.join(rel_root, fn) if rel_root != "." else fn)
        cpio_out = subprocess.check_output(
            ["cpio", "-o", "-H", "newc", "--quiet"],
            input=("\n".join(sorted(files)) + "\n").encode(),
            cwd=d_off,
        )
        p2_new = gzip.compress(cpio_out, compresslevel=6)

    open(kpath, "wb").write(off_k)
    open(rpath, "wb").write(p1_orig + p2_new)
    print("  Updated kernel-ranchu and hybrid ramdisk.img.")

if need_64only:
    print("  Fetching official Android 11 API 30 64-bit-only vendor partition (~19 MB)...")
    off_v_disk = zf.read("arm64-v8a/vendor.img")
    # Extract ext4 'vendor' partition from GPT disk image
    hdr = off_v_disk[512:512 + 88]
    _, _, _, _, _, _, _, _, _, _, part_lba, num_parts, part_sz = struct.unpack("<8sIIIIQQQQ16sQII", hdr)
    off_v_ext4 = None
    for i in range(num_parts):
        ent = off_v_disk[part_lba * 512 + i * part_sz : part_lba * 512 + (i + 1) * part_sz]
        if ent[:16] == b"\x00" * 16:
            continue
        s_lba, e_lba, _ = struct.unpack("<QQQ", ent[32:56])
        if int.from_bytes(off_v_disk[s_lba * 512 + 0x438 : s_lba * 512 + 0x43a], "little") == 0xef53:
            off_v_ext4 = bytearray(off_v_disk[s_lba * 512 : (e_lba + 1) * 512])
            break
    assert off_v_ext4 is not None, "Failed to locate ext4 partition inside official vendor.img"

    # Patch official vendor/etc/fstab.ranchu in-place to match unencrypted userdata.img
    old_data = b"/dev/block/vdc   /data     ext4      noatime,nosuid,nodev,nomblk_io_submit,errors=panic   wait,check,quota,fileencryption=aes-256-xts:aes-256-cts,reservedsize=128M,fsverity,keydirectory=/metadata/vold/metadata_encryption\n"
    new_data_core = b"/dev/block/vdc   /data     ext4      noatime,nosuid,nodev,nomblk_io_submit,errors=panic   wait,check,quota,reservedsize=128M\n"
    new_data = new_data_core + b"#" * (len(old_data) - len(new_data_core) - 1) + b"\n"
    old_meta = b"/dev/block/platform/a003c00.virtio_mmio/by-name/metadata    /metadata    ext4    noatime,nosuid,nodev    wait,formattable,first_stage_mount\n"
    new_meta = b"#" * (len(old_meta) - 1) + b"\n"
    idx_d = off_v_ext4.find(old_data)
    idx_m = off_v_ext4.find(old_meta)
    assert idx_d != -1 and idx_m != -1, "Unexpected fstab.ranchu layout in official vendor.img"
    off_v_ext4[idx_d : idx_d + len(old_data)] = new_data
    off_v_ext4[idx_m : idx_m + len(old_meta)] = new_meta

    # Locate 'system' and 'vendor' LP extents inside system.img (GPT -> super)
    with open(spath, "r+b") as f:
        f.seek(512)
        hdr = f.read(88)
        _, _, _, _, _, _, _, _, _, _, part_lba, num_parts, part_sz = struct.unpack("<8sIIIIQQQQ16sQII", hdr)
        super_off = None
        f.seek(part_lba * 512)
        for _ in range(num_parts):
            ent = f.read(part_sz)
            if ent[:16] == b"\x00" * 16: continue
            s_lba, _, _ = struct.unpack("<QQQ", ent[32:56])
            name = ent[56:128].decode("utf-16le", "ignore").rstrip("\x00")
            if name == "super":
                super_off = s_lba * 512
                break
        assert super_off is not None, "super partition not found in system.img"

        f.seek(super_off + 12288)
        _, _, _, mhdr_sz = struct.unpack("<IHHI", f.read(12))
        f.seek(super_off + 12288 + 80)
        p_off, p_num, p_esz = struct.unpack("<III", f.read(12))
        e_off, e_num, e_esz = struct.unpack("<III", f.read(12))
        base = super_off + 12288 + mhdr_sz
        lp = {}
        for j in range(p_num):
            f.seek(base + p_off + j * p_esz)
            pname = f.read(36).split(b"\x00", 1)[0].decode()
            _, fei, nec, _ = struct.unpack("<IIII", f.read(16))
            f.seek(base + e_off + fei * e_esz)
            nsect, _, tdata, _ = struct.unpack("<QIQI", f.read(24))
            lp[pname] = (super_off + tdata * 512, nsect * 512)

        # 1) Write 64-bit vendor ext4 into super's vendor slot
        v_off, v_sz = lp["vendor"]
        assert len(off_v_ext4) <= v_sz, f"Official vendor ({len(off_v_ext4)}) > super slot ({v_sz})"
        f.seek(v_off)
        f.write(off_v_ext4)
        if len(off_v_ext4) < v_sz:
            f.write(b"\x00" * (v_sz - len(off_v_ext4)))
        print(f"  Installed 64-bit vendor ext4 ({len(off_v_ext4)} bytes) into super @ {hex(v_off)}.")

        # 2) Patch system/build.prop inside super's system partition (same-length) to 64-bit-only
        s_off, s_sz = lp["system"]
        f.seek(s_off)
        sys_buf = f.read(s_sz)
        for old, new in [
            (b"ro.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi\n",
             b"ro.product.cpu.abilist=arm64-v8a\n###################\n"),
            (b"ro.product.cpu.abilist32=armeabi-v7a,armeabi\n",
             b"ro.product.cpu.abilist32=\n##################\n"),
        ]:
            assert len(old) == len(new)
            pos = sys_buf.find(old)
            if pos != -1:
                f.seek(s_off + pos)
                f.write(new)
                print(f"  Patched system/build.prop @ {hex(s_off + pos)}: {new.splitlines()[0].decode()}")

    # Update host-side build.prop
    bp_txt = bp_txt.replace("ro.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi", "ro.product.cpu.abilist=arm64-v8a")
    bp_txt = bp_txt.replace("ro.product.cpu.abilist32=armeabi-v7a,armeabi", "ro.product.cpu.abilist32=")
    open(bpath, "w").write(bp_txt)

    # Update advancedFeatures.ini for 64-bit vendor graphics HAL (RefCountPipe/HostComposition/Vulkan)
    open(apath, "w").write(
        "GrallocSync = on\nGLDMA = on\nLogcatPipe = on\nGLAsyncSwap = on\n"
        "GLESDynamicVersion = on\nWifi = on\nHostComposition = on\nRefCountPipe = on\n"
        "VirtioInput = on\nDynamicPartition = on\nMultiDisplay = on\nYUVCache = on\n"
        "GLDirectMem = on\nVulkan = on\nVulkanNullOptionalStrings = on\n"
        "VulkanIgnoredHandles = on\nMac80211hwsimUserspaceManaged = on\nDeviceSkinOverlay = on\n"
    )
    print("  Updated build.prop and advancedFeatures.ini.")
PY

AVD_DIR="$HOME/.android/avd/${AVD_NAME}.avd"
if [[ -f "$AVD_DIR/config.ini" && "${3:-}" != "--wipe" ]]; then
  echo "[4/5] Existing AVD '$AVD_NAME' found — keeping userdata/installed apps (pass --wipe as 3rd arg to recreate) ..."
else
  echo "[4/5] Creating AVD '$AVD_NAME' (pixel_4, arm64-v8a) ..."
  echo "no" | "$AVDMANAGER" create avd \
    -n "$AVD_NAME" \
    -k "system-images;android-30;default;arm64-v8a" \
    -d pixel_4 \
    --force
fi

echo "[5/5] Tuning AVD config.ini (4 GB RAM, host GPU, keyboard) ..."
CFG="$HOME/.android/avd/${AVD_NAME}.avd/config.ini"
python3 - "$CFG" <<'PY'
import sys
p = sys.argv[1]
txt = open(p).read()
overrides = {
    "hw.gpu.enabled": "yes",
    "hw.gpu.mode": "host",
    "hw.keyboard": "yes",
    "hw.ramSize": "4096",
    "vm.heapSize": "512M",
}
lines = txt.splitlines()
seen = set()
out = []
for line in lines:
    if "=" in line:
        k = line.split("=", 1)[0]
        if k in overrides:
            out.append(f"{k}={overrides[k]}")
            seen.add(k)
            continue
    out.append(line)
for k, v in overrides.items():
    if k not in seen:
        out.append(f"{k}={v}")
open(p, "w").write("\n".join(out) + "\n")
PY

echo ""
echo "Done! Launch and forward MCP with:"
echo "  ./scripts/start_mac_arm64_avd.sh $AVD_NAME 60149"
