"""Patched .NET programs, compared method by method (dotnet_diff.py). The programs are compiled here with the C# compiler that
PowerShell brings; they are only read, never run."""
import os
import random
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

import dotnet_diff as dd
import patch_diff as pd

SOURCE = r"""
using System;
using System.Collections.Generic;
namespace App {
  public class Licence {
    public bool IsValid(string k) { if (k == null || k.Length < 5) return false; return k[0] == 'A' && Check(k); }
    bool Check(string k) { int s = 0; foreach (char c in k) s += c; return s % 7 == 3; }
    public string Edition() { return "Trial version"; }
    public void Ask(string k) { if (Check(k)) { Console.WriteLine("ok"); } Console.WriteLine("asked"); Nag(); }
    public void Nag() { Console.WriteLine("buy it"); Console.WriteLine("now"); }
    public Dictionary<string, List<int>> Map<T>(T x, ref int n, int[,] g) { n++; return new Dictionary<string, List<int>>(); }
    public class Inner { public void Go() { Console.WriteLine("go"); } }
  }
}
"""
VARIANTS = {
    "a": [],
    "again": [("using System;", "using System; using System.Text;"),       # another build of the same code: other numbers inside
              ("public class Inner {", "public class Inner { static Type t = typeof(StringBuilder); public object T() { return t; } ")],
    "crack": [("if (k == null || k.Length < 5) return false; return k[0] == 'A' && Check(k);", "return true;"), ("Trial version", "Full version"),
              (" Nag(); }", " }"), ('Console.WriteLine("buy it"); Console.WriteLine("now");', "")],
    "extra": [('Console.WriteLine("go");', 'Console.WriteLine("go"); System.Diagnostics.Process.Start("nothing.exe"); Beep(1, 1);'),
              ("public class Inner {", 'public class Inner { [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool Beep(int a, int b); ')],
}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    shell = shutil.which("powershell") if os.name == "nt" else shutil.which("pwsh")
    if not shell:
        pytest.skip("needs PowerShell to compile the test programs")
    root = tmp_path_factory.mktemp("net")
    script = []
    for name, changes in VARIANTS.items():
        code = SOURCE
        for old, new in changes:
            assert code.count(old) == 1, old
            code = code.replace(old, new)
        (root / f"{name}.cs").write_text(code, encoding="utf-8")
        script.append(f"Add-Type -TypeDefinition ([IO.File]::ReadAllText('{root / (name + '.cs')}')) -OutputAssembly '{root / (name + '.dll')}' "
                      "-IgnoreWarnings -WarningAction SilentlyContinue -ErrorAction Stop")
    if os.name == "nt":                         # Windows PowerShell has no -IgnoreWarnings next to -TypeDefinition
        script = [x.replace("-IgnoreWarnings ", "") for x in script]
    env = {k: v for k, v in os.environ.items() if k.lower() != "psmodulepath"}
    p = subprocess.run([shell, "-NoProfile", "-Command", "; ".join(script)], capture_output=True, text=True, errors="replace", timeout=120, env=env)
    assert p.returncode == 0 and (root / "extra.dll").is_file(), p.stdout + p.stderr
    return root


def rows(res):
    return {r["func"].split("::")[-1]: (r["kind"], r["text"]) for r in res["ranges"]}


def test_a_crack_is_described_method_by_method(built):
    res = pd.compare(built / "a.dll", built / "crack.dll")
    assert res["level"] == "patch" and res["signs"] == [] and res["dotnet"]
    got = rows(res)
    assert got["IsValid"] == ("return", "fonksiyon hiçbir şey yapmadan sabit değer döndürüyor (1)")
    assert got["Edition"] == ("return", "döndürülen sabit değer değiştirilmiş ('Trial version' → 'Full version')")
    assert got["Ask"] == ("nop", "çağrı silinmiş: Licence::Nag") and got["Nag"] == ("return", "fonksiyonun içi boşaltılmış")
    assert set(got) == {"IsValid", "Edition", "Ask", "Nag"}


def test_other_numbers_for_the_same_code_are_not_a_change(built):
    res = pd.compare(built / "a.dll", built / "again.dll")
    assert set(rows(res)) <= {".cctor", "T"} and not res["structural"]


def test_a_patch_that_brings_something_along(built):
    res = pd.compare(built / "a.dll", built / "extra.dll")
    assert res["level"] == "added" and res["structural"]
    assert "yeni DLL yükletiyor: user32.dll" in res["signs"] and "yeni eklenen kod program başlatıyor (Process::Start)" in res["signs"]


def test_bytes_changed_in_place(built, tmp_path):
    data = bytearray((built / "a.dll").read_bytes())
    net = dd.Assembly(bytes(data))
    code = net.code(net.methods()["App.Licence::IsValid(string)"][0])
    at = data.find(code)
    data[at:at + 2] = b"\x17\x2a"                               # return 1; the rest stays behind
    (tmp_path / "p.dll").write_bytes(data)
    res = pd.compare(built / "a.dll", tmp_path / "p.dll")
    assert rows(res) == {"IsValid": ("return", "fonksiyon hiçbir şey yapmadan sabit değer döndürüyor (1)")}


def test_damaged_files_end_in_a_readable_answer(built, tmp_path):
    good = (built / "a.dll").read_bytes()
    rnd = random.Random(7)
    for i in range(150):
        bad = bytearray(good)
        for _ in range(rnd.choice((1, 4, 40))):
            bad[rnd.randrange(0x200, len(bad))] = rnd.randrange(256)
        (tmp_path / "bad.dll").write_bytes(bad if i % 5 else bad[:rnd.randrange(0x200, len(bad))])
        try:
            assert pd.compare(built / "a.dll", tmp_path / "bad.dll")["level"] in ("same", "patch", "added", "other_build")
        except ValueError:
            pass


def test_short_and_long_spellings_are_the_same():
    short = bytes([0x02, 0x2D, 0x02, 0x16, 0x2A, 0x1F, 0x05, 0x2A])                       # ldarg.0; brtrue.s +2; ldc.i4.0; ret; ldc.i4.s 5; ret
    long = b"\xfe\x09\x00\x00" + b"\x3a" + struct.pack("<i", 6) + b"\x20\x00\x00\x00\x00" + b"\x2a" + b"\x20\x05\x00\x00\x00" + b"\x2a"
    want = [("ldarg", 0), ("brtrue", 4), ("ldc", 0), ("ret", None), ("ldc", 5), ("ret", None)]
    assert list(dd.decode(short, str)) == want == list(dd.decode(long, str))


@pytest.mark.parametrize("old,new,kind,text", [
    ([("ldarg", 1), ("brfalse", 3), ("nop", None), ("ret", None)], [("ldarg", 1), ("brtrue", 3), ("nop", None), ("ret", None)], "jump", "koşul tersine çevrilmiş"),
    ([("ldarg", 1), ("brfalse", 3), ("ldarg", 0), ("throw", None)], [("ldarg", 1), ("pop", None), ("br", 4), ("ldarg", 0), ("throw", None)],
     "jump", "koşullu atlama her zaman yapılıyor (kontrol atlanıyor)"),
    ([("ldarg", 1), ("brfalse", 3), ("ldarg", 0), ("throw", None)], [("ldarg", 1), ("pop", None), ("ldarg", 0), ("throw", None)],
     "nop", "koşullu atlama silinmiş (kontrol sonucu artık önemsenmiyor)"),
    ([("ldarg", 0), ("ldstr", "'http://a'"), ("call", "X::F()"), ("ret", None)], [("ldarg", 0), ("ldstr", "'http://b'"), ("call", "X::F()"), ("ret", None)],
     "text", "metin değişmiş: 'http://a' → 'http://b'"),
])
def test_kinds_of_change(old, new, kind, text):
    assert dd._describe(old, new) == (kind, text)


def test_not_dotnet_is_said_so():
    with pytest.raises(ValueError):
        dd.Assembly(Path(__file__).read_bytes())
