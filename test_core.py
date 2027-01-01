from kernelwatch.core import compare_snapshots, collect_modules, collect_processes, sha256_file
import hashlib

def test_module_parser(tmp_path):
    p = tmp_path / "modules"
    p.write_text("demo_mod 123 0 - Live 0x0\n")
    assert collect_modules(str(p))[0]["name"] == "demo_mod"

def test_snapshot_diff_detects_added_module():
    baseline = {"kernel_modules": [], "critical_binaries": [], "security_config": [], "processes": []}
    current = {"kernel_modules": [{"name": "odd_mod", "size": "1", "used_by": "0", "state": "Live"}],
               "critical_binaries": [], "security_config": [], "processes": []}
    result = compare_snapshots(baseline, current)
    assert result["summary"]["finding_count"] == 1
    assert result["findings"][0]["severity"] == "high"

def test_hash(tmp_path):
    p = tmp_path / "x"; p.write_text("hello")
    assert sha256_file(str(p)) == hashlib.sha256(b"hello").hexdigest()

def test_process_inventory_handles_missing_root():
    assert collect_processes("/path/that/does/not/exist") == []
