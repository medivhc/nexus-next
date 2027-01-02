"""Real harmless ELF readelf fixtures; no executable payload invocation."""
import copy
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ci_cli_runtime import (
    DEFAULT_DIRS, INTERP, READELF, _collect, collect_runtime, file_digest,
    parse_readelf, require_environment, resolve_needed, trusted_path,
    mapped_dynamic, inspect_elf,
)

# The Dot Cloud filesystem reports / owned UID1000 and system image files
# UID65534. Production must still require root-owned system paths. Explicitly
# label diagnostic non-production test, never promote this as protected evidence.
OWNERS = frozenset({0, os.getuid(), 65534})


def fixture_collect(path, env=None):
    fd = os.open(path, os.O_RDONLY)
    try:
        return _collect(fd, {} if env is None else env,
                        owners=OWNERS, trust_mode="mapped-fixture-only")
    finally:
        os.close(fd)


@unittest.skipUnless(os.name == "posix" and hasattr(os, "pread") and READELF.is_file(),
                     "Linux readelf fixture environment required")
class RuntimeClosureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cc = shutil.which("gcc")

    def compile(self, name, source, *args):
        if not self.cc:
            self.skipTest("system GCC not available")
        src = self.root / (name + ".c")
        bin = self.root / name
        src.write_text(source)
        p = subprocess.run([self.cc, str(src), *args, "-o", str(bin)],
                           cwd=self.root, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
        self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))
        return bin

    def test_actual_harmless_system_elf_complete_closure(self):
        cli = Path("/usr/bin/true")
        result = fixture_collect(cli)
        self.assertEqual(result["trust_mode"], "mapped-fixture-only")
        self.assertIn("libc.so.6", result["declared_graph"]["@cli"]["needed"])
        self.assertIn(result["interpreter"], result["runtime_libraries"])
        self.assertGreaterEqual(len(result["runtime_libraries"]), 2)
        for path, sha in result["runtime_libraries"].items():
            fd = os.open(path, os.O_RDONLY)
            try:
                self.assertEqual(file_digest(fd), sha)
            finally:
                os.close(fd)
        self.assertEqual(result, fixture_collect(cli))
        print("ACTUAL_HARMLESS_ELF", cli, "closure", len(result["runtime_libraries"]),
              "glibc", result["glibc"], "hash", result["entry_sha256"])

    def test_actual_compiled_plain_elf_and_renamed_copy(self):
        cli = self.compile("plain", "int main(void) {return 0;}\n")
        one = fixture_collect(cli)
        other = self.root / "renamed"
        shutil.copyfile(cli, other)
        self.assertEqual(one, fixture_collect(other))
        self.assertIn("libc.so.6", one["declared_graph"]["@cli"]["needed"])
        print("ACTUAL_C_ELF", one["entry_sha256"], "closure", len(one["runtime_libraries"]))

    def test_reject_actual_runpath_and_legacy_rpath(self):
        for name, flags in (("runpath", ("-Wl,-rpath,$ORIGIN",)),
                            ("rpath", ("-Wl,--disable-new-dtags,-rpath,$ORIGIN",)),
                            ("nodefaultlib", ("-Wl,-z,nodefaultlib",)),
                            ("audit", ("-Wl,--audit,libnexus_fixture_audit.so",))):
            bin = self.compile(name, "int main(void) {return 0;}\n", *flags)
            with self.assertRaisesRegex(ValueError, "loader search semantics"):
                fixture_collect(bin)

    def test_reject_actual_missing_dependency(self):
        self.compile("libnx_fixture_missing.so", "int value(void) {return 0;}\n",
                     "-shared", "-fPIC", "-Wl,-soname,libnx_fixture_missing.so")
        bin = self.compile("missing", "extern int value(void); int main(void) {return value();}\n",
                           "-L" + str(self.root), "-lnx_fixture_missing")
        with self.assertRaisesRegex(ValueError, "missing or ambiguous default runtime dependency"):
            fixture_collect(bin)

    def test_reject_actual_absolute_needed_and_wrong_interpreter(self):
        self.compile("libnx_fixture_absolute.so", "int value(void) {return 0;}\n",
                     "-shared", "-fPIC", "-Wl,-soname,/tmp/libnx_fixture_absolute.so")
        bin = self.compile("absolute", "extern int value(void); int main(void) {return value();}\n",
                           "-L" + str(self.root), "-lnx_fixture_absolute")
        with self.assertRaisesRegex(ValueError, "unsafe ELF dependency name"):
            fixture_collect(bin)
        bin = self.compile("wrong-interpreter", "int main(void) {return 0;}\n",
                           "-Wl,--dynamic-linker=/tmp/ld-nx-missing.so")
        with self.assertRaisesRegex(ValueError, "nondefault interpreter"):
            fixture_collect(bin)

    def test_reject_actual_static_and_invalid_file(self):
        static = self.compile("static", "void _start(void) {for (;;) {}}\n",
                              "-nostdlib", "-static", "-fno-pie", "-no-pie")
        with self.assertRaisesRegex(ValueError, "missing/static"):
            fixture_collect(static)
        invalid = self.root / "invalid"
        invalid.write_bytes(b"not ELF")
        with self.assertRaises(ValueError):
            fixture_collect(invalid)

    def test_reject_loader_overrides(self):
        for name in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "GLIBC_TUNABLES"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "loader environment"):
                require_environment({name: "not-empty"})

    def test_reject_cache_redirect_and_hwcaps_without_access(self):
        dirs = {p.resolve(strict=True) for p in DEFAULT_DIRS if p.is_dir()}
        for row in (("libc6,x86-64", Path("/tmp/libc.so.6")),
                    ('libc6,x86-64, hwcap: "x86-64-v3"', Path("/lib/libc.so.6"))):
            with self.assertRaisesRegex(ValueError, "nondefault or hwcaps"):
                resolve_needed("libc.so.6", {"libc.so.6": [row]}, dirs, OWNERS)

    def test_production_ownership_not_weakened_on_mapped_cloud(self):
        path = Path("/usr/bin/true")
        fd = os.open(path, os.O_RDONLY)
        try:
            if os.stat("/").st_uid != 0:
                with self.assertRaisesRegex(ValueError, "untrusted system"):
                    collect_runtime(fd, {})
            else:
                result = collect_runtime(fd, {})
                self.assertEqual(result["trust_mode"], "root-owned-system")
        finally:
            os.close(fd)

    def test_symlink_chain_through_untrusted_or_writable_directory(self):
        # Explicit writable ancestor rather than assuming /tmp's mode.
        writable = self.root / "writable"
        writable.mkdir()
        writable.chmod(0o777)
        p = writable / "linked"
        p.symlink_to("/usr/bin/true")
        with self.assertRaisesRegex(ValueError, "writable system path|untrusted system path"):
            trusted_path(p, OWNERS)


    def test_reject_empty_loader_override_presence(self):
        for key in ("LD_TRACE_LOADED_OBJECTS", "LD_SHOW_AUXV", "LD_PRELOAD", "GLIBC_TUNABLES"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "loader environment"):
                require_environment({key: ""})

    def mutate_true_dynamic(self, mutate):
        b = bytearray(Path("/usr/bin/true").read_bytes())
        phoff = struct.unpack_from("<Q", b, 32)[0]
        ents, count = struct.unpack_from("<HH", b, 54)
        ph = next(phoff+i*ents for i in range(count)
                  if struct.unpack_from("<I", b, phoff+i*ents)[0] == 2)
        off = struct.unpack_from("<Q", b, ph+8)[0]
        size = struct.unpack_from("<Q", b, ph+32)[0]
        mutate(b, ph, off, size)
        fd = os.memfd_create("never-executed-ELF-fixture")
        self.addCleanup(os.close, fd)
        os.write(fd,b)
        return fd

    def test_reject_program_header_offset_virtual_mapping_disagreement(self):
        def alternate_table(b, ph, off, size):
            table = bytearray(b[off:off+size])
            hit = next(i for i in range(0,size,16)
                       if struct.unpack_from("<q",table,i)[0]==1)
            struct.pack_into("<qQ", table, hit, 21, 0)
            fake_offset = (len(b)+7)//8*8
            b.extend(bytes(fake_offset-len(b)))
            b.extend(table)
            struct.pack_into("<Q", b, ph+8, fake_offset)
        fd = self.mutate_true_dynamic(alternate_table)
        # readelf still returns a complete-looking but empty NEEDED table.
        text = subprocess.run([str(READELF), "-W", "-h", "-l", "-d", f"/proc/self/fd/{fd}"],
                              pass_fds=(fd,), check=True, capture_output=True, text=True).stdout
        self.assertEqual(parse_readelf(text, entry=True)["needed"], [])
        with self.assertRaisesRegex(ValueError, "file and virtual mappings disagree"):
            inspect_elf(fd, READELF, entry=True)

    def test_reject_unmapped_dynamic_string_table(self):
        def invalid_strtab(b, _ph, off, size):
            hit = next(i for i in range(off,off+size,16)
                       if struct.unpack_from("<q",b,i)[0]==5)
            struct.pack_into("<Q",b,hit+8,2**63)
        fd = self.mutate_true_dynamic(invalid_strtab)
        with self.assertRaisesRegex(ValueError, "not uniquely file-backed"):
            mapped_dynamic(fd, entry=True)

    def test_reject_overlapping_load_pages(self):
        def overlapping_load(b, _ph, _off, _size):
            phoff = struct.unpack_from("<Q", b, 32)[0]
            ents, count = struct.unpack_from("<HH", b, 54)
            slots = [phoff+i*ents for i in range(count)
                     if struct.unpack_from("<I", b, phoff+i*ents)[0] == 1]
            b[slots[1]:slots[1]+ents] = b[slots[0]:slots[0]+ents]
        fd = self.mutate_true_dynamic(overlapping_load)
        with self.assertRaisesRegex(ValueError, "ambiguous PT_LOAD page mapping"):
            mapped_dynamic(fd, entry=True)


if __name__ == "__main__":
    unittest.main()
