"""Standalone installer, uninstaller, and manual-pak exporter for RoadCraft Route Autopilot.

Works completely independently of RoadCraft Mod Manager:
  python -I standalone/standalone_cli.py install [--game <dir>] [--force]
  python -I standalone/standalone_cli.py uninstall [--game <dir>]
  python -I standalone/standalone_cli.py export-manual [--game <dir>] [--out <dir>]
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
MOD_ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import pak_cache
import sslbin_canon
import sslbin_classdb
import sslc
from pak_patch import rebuild
from sslbin_classdb import class_entries
from sslbin_model import Module

PAK_RELPATHS = {
    "default_ssl.pak": os.path.join("root", "paks", "client", "default", "default_ssl.pak"),
    "default_other.pak": os.path.join("root", "paks", "client", "default", "default_other.pak"),
    "resources.pak": os.path.join("root", "paks", "client", "resources.pak"),
}
NON_RETAIL_RELPATH = os.path.join("root", "paks", "client", "default", "default_non_retail_resources.pak")

WORK_DIR = os.path.join(MOD_ROOT, ".work")
BACKUP_DIR = os.path.join(WORK_DIR, "backup")
BUILD_DIR = os.path.join(WORK_DIR, "build")
CORPUS_DIR = os.path.join(WORK_DIR, "corpus", "release")
SSL_SRC_DIR = os.path.join(WORK_DIR, "ssl_src")
CLASSDB_PATH = os.path.join(WORK_DIR, "classdb.json")
STATE_PATH = os.path.join(BACKUP_DIR, "state.json")

KEYMAP = "ssl/input/keymap_project.sso"
TRUCKS = "ssl/autogen_designer_wizard/trucks/"


def find_game_dir():
    env_dir = os.environ.get("ROADCRAFT_DIR", "").strip()
    if env_dir and os.path.isdir(env_dir):
        return env_dir
    cands = [
        r"C:\Program Files (x86)\Steam\steamapps\common\RoadCraft",
        r"C:\Program Files\Steam\steamapps\common\RoadCraft",
    ]
    for d in ("D", "E", "F", "G", "C"):
        cands.append(rf"{d}:\SteamLibrary\steamapps\common\RoadCraft")
        cands.append(rf"{d}:\Games\Steam\steamapps\common\RoadCraft")
    for p in cands:
        if os.path.isdir(p):
            return p
    return cands[0]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def files_same(a, b):
    return os.path.isfile(a) and os.path.isfile(b) and os.path.getsize(a) == os.path.getsize(b) and sha256_file(a) == sha256_file(b)


def is_game_running():
    try:
        out = subprocess.check_output(["tasklist", "/NH", "/FO", "CSV"], stderr=subprocess.DEVNULL, text=True, errors="replace")
        return any(l.split(",", 1)[0].strip('"').lower().startswith("roadcraft") for l in out.splitlines() if l.strip())
    except Exception:
        return False


def is_pak_modded(name, path):
    if not os.path.isfile(path):
        return None
    with zipfile.ZipFile(path, "r") as z:
        if name == "default_ssl.pak":
            return "ssl/route_mod/route_autopilot_release.sslbin" in z.namelist()
        if name == "resources.pak":
            return "ssl/route_mod/route_autopilot.ssc.resource" in z.namelist()
        if name == "default_other.pak":
            return "RouteModToggle" in z.read(KEYMAP).decode("utf-8", "replace")
    return False


def load_manifest():
    with open(os.path.join(MOD_ROOT, "mod.json"), "r", encoding="utf-8") as f:
        return json.load(f)


def load_state():
    if os.path.isfile(STATE_PATH):
        try:
            return json.load(open(STATE_PATH, encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_state(st):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=2, ensure_ascii=False)
    os.replace(tmp, STATE_PATH)


def refresh_from_game(game_dir):
    print("[1/4] Проверка формата .cache текущей версии игры...")
    for name, rel in PAK_RELPATHS.items():
        gp = os.path.join(game_dir, rel)
        gc = gp + ".cache"
        if os.path.isfile(gc):
            if pak_cache.build_cache(gp) != open(gc, "rb").read():
                raise SystemExit(f"ОШИБКА: формат {name}.cache изменился в обновлении игры!")

    print("[2/4] Сохранение оригинальных паков в .work/backup/...")
    os.makedirs(BACKUP_DIR, exist_ok=True)
    hashes = {}
    for name, rel in PAK_RELPATHS.items():
        gp = os.path.join(game_dir, rel)
        if is_pak_modded(name, gp):
            raise SystemExit(f"ОШИБКА: {gp} уже содержит мод, нельзя сохранять в backup/!")
        dst = os.path.join(BACKUP_DIR, name)
        shutil.copy2(gp, dst)
        if os.path.isfile(gp + ".cache"):
            shutil.copy2(gp + ".cache", dst + ".cache")
        else:
            open(dst + ".cache", "wb").write(pak_cache.build_cache(dst))
        hashes[name] = sha256_file(dst)

    print("[3/4] Распаковка SSL-корпуса и исходников игры...")
    if os.path.exists(CORPUS_DIR):
        shutil.rmtree(CORPUS_DIR)
    os.makedirs(CORPUS_DIR, exist_ok=True)
    with zipfile.ZipFile(os.path.join(BACKUP_DIR, "default_ssl.pak"), "r") as z:
        for e in z.infolist():
            if e.filename.endswith("_release.sslbin"):
                out = os.path.join(CORPUS_DIR, e.filename.replace("/", os.sep))
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with z.open(e) as s, open(out, "wb") as d:
                    shutil.copyfileobj(s, d)

    non_retail = os.path.join(game_dir, NON_RETAIL_RELPATH)
    if not os.path.isfile(non_retail):
        raise SystemExit(f"ОШИБКА: не найден {non_retail}")
    if os.path.exists(SSL_SRC_DIR):
        shutil.rmtree(SSL_SRC_DIR)
    os.makedirs(SSL_SRC_DIR, exist_ok=True)
    with zipfile.ZipFile(non_retail, "r") as z:
        for e in z.infolist():
            if e.filename.endswith((".ssc", ".ssl")):
                out = os.path.join(SSL_SRC_DIR, e.filename.replace("/", os.sep))
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with z.open(e) as s, open(out, "wb") as d:
                    shutil.copyfileobj(s, d)

    print("[4/4] Сборка базы классов classdb.json...")
    db = sslbin_classdb.build(CORPUS_DIR)
    sslbin_classdb.add_source_attrs(db, SSL_SRC_DIR)
    os.makedirs(os.path.dirname(CLASSDB_PATH), exist_ok=True)
    with open(CLASSDB_PATH, "w", encoding="utf-8") as f:
        json.dump(db, f)
    save_state({"backup_sha256": hashes, "updated_at": time.strftime("%Y-%m-%d %H:%M:%S")})


def _find_block(text, key, start=0):
    i = text.find(key + "   =   {", start)
    if i < 0:
        return None
    depth = 0
    for k in range(text.index("{", i), len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text.rfind("\n", 0, i) + 1, k + 1


def _truck_cls(truck, base=False):
    name = f"auto_base_{truck}" if base else f"auto_{truck}"
    return f"{TRUCKS}{'base/' if base else ''}{name}/{name}.cls"


def _compile_all_deltas(manifest):
    """Compile SSL modules & generate per-pak replacement/addition dicts from BACKUP_DIR."""
    db = json.load(open(CLASSDB_PATH, encoding="utf-8"))
    orig_ssl = os.path.join(BACKUP_DIR, "default_ssl.pak")
    orig_res = os.path.join(BACKUP_DIR, "resources.pak")
    orig_other = os.path.join(BACKUP_DIR, "default_other.pak")

    zs, zr = zipfile.ZipFile(orig_ssl), zipfile.ZipFile(orig_res)
    res_names = set(zr.namelist())
    ssl_add, ssl_repl, res_add, res_repl = {}, {}, {}, {}
    new_resources = {}

    def res_of(mod):
        base = "ssl/" + mod.replace(".", "/")
        for ext in ("ssc", "ssl"):
            if f"{base}.{ext}.resource" in (res_names | set(new_resources.values())):
                return f"{base}.{ext}.resource"
        raise SystemExit(f"no descriptor for imported module {mod}")

    for rel in manifest["new_modules"]:
        src = open(os.path.join(MOD_ROOT, "ssl", rel.replace("/", os.sep)), encoding="utf-8").read()
        modname = rel.rsplit(".", 1)[0].replace("/", ".")
        body = sslc.compile_source(src, modname, db)
        mod = Module("<new>", sslc.wrap(body))
        for name, entry in class_entries(mod, modname):
            db[name] = entry
        base = rel.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        path = "ssl/" + rel.rsplit(".", 1)[0]
        for cfg in ("release", "profile"):
            ssl_add[f"{path}_{cfg}.sslbin"] = sslc.wrap(body)
        ext = rel.rsplit(".", 1)[1]
        links = sorted(["res://spdb/full.spdb.resource"] + ["res://" + res_of(im) for im in sslc.P.parse(src).imports])
        lines = [
            "__configurations: []", "__display_modes: []", "__launch_modes: []", "__platforms: []",
            "__type: res_desc_ssl", "isClientReplicaModule: false", "isServerReplicaModule: false", "links:",
        ] + [f"- {l}" for l in links] + [
            f"moduleName: {modname}", "replicas: []", "spdbDebug: ''", "spdbProfile: ''", "spdbRelease: ''",
            f"ssl: {base}.{ext}", f"sslbinDebug: {base}_debug.sslbin", f"sslbinProfile: {base}_profile.sslbin",
            f"sslbinRelease: {base}_release.sslbin",
        ]
        desc = f"{path}.{ext}.resource"
        res_add[desc] = ("\r\n".join(lines) + "\r\n").encode()
        new_resources[modname] = desc
        res_names.add(desc)
        print(f"new     {rel}: {len(body)} bytes")

    for h in manifest["entry_hooks"]:
        rel = h["target"]
        vsrc = open(os.path.join(SSL_SRC_DIR, "ssl", rel.replace("/", os.sep)), encoding="utf-8").read()
        lines = vsrc.replace("\r\n", "\n").split("\n")
        imp_line = f"import {h['import']}"
        imp_idx = [i for i, l in enumerate(lines) if l.startswith("import ")]
        ins = False
        for i in imp_idx:
            if lines[i] > imp_line:
                lines.insert(i, imp_line)
                ins = True
                break
        if not ins:
            lines.insert(imp_idx[-1] + 1, imp_line)
        fi = next(i for i, l in enumerate(lines) if l.strip().startswith(f"func {h['function']}("))
        ei = next(i for i in range(fi + 1, len(lines)) if lines[i].strip() == "end")
        lines.insert(ei, h["insert_before_end"])
        psrc = "\r\n".join(lines)
        modname = rel.rsplit(".", 1)[0].replace("/", ".")
        body = sslc.compile_source(psrc, modname, db)
        path = "ssl/" + rel.rsplit(".", 1)[0]
        orig = zs.read(f"{path}_release.sslbin")
        a = sslbin_canon.canon(sslbin_canon.from_bytes(body))
        b = sslbin_canon.canon(sslbin_canon.from_bytes(orig[16:]))
        if a["classes"] != b["classes"] or len(a["funcs"]) != len(b["funcs"]):
            raise SystemExit(f"{rel}: class/function layout mismatch!")
        for fa, fb in zip(a["funcs"], b["funcs"]):
            if fa != fb and fa[0] != h["function"]:
                raise SystemExit(f"{rel}: unexpected change in {fa[0]}")
        for cfg in ("release", "profile"):
            hdr = zs.read(f"{path}_{cfg}.sslbin")[:16]
            ssl_repl[f"{path}_{cfg}.sslbin"] = hdr[:12] + struct.pack("<I", len(body)) + body
        desc = f"{path}.{rel.rsplit('.', 1)[1]}.resource"
        dlines = zr.read(desc).decode().split("\r\n")
        i = dlines.index("links:") + 1
        j = i
        while dlines[j].startswith("- "):
            j += 1
        extra_links = ["res://" + new_resources[im] for im in sslc.P.parse(psrc).imports if im in new_resources]
        dlines[i:j] = [f"- {l}" for l in sorted(set(l[2:] for l in dlines[i:j]) | set(extra_links))]
        res_repl[desc] = "\r\n".join(dlines).encode()
        print(f"patched {rel}: OK")

    zs.close()
    zr.close()

    # default_other.pak deltas
    zo = zipfile.ZipFile(orig_other)
    zo_names = set(zo.namelist())
    other_repl = {}

    # Keymap
    klines = zo.read(KEYMAP).decode("utf-8").split("\r\n")
    at = [
        n for n in range(len(klines) - 2)
        if klines[n] == "         EagleCamera   =   {"
        and klines[n + 1].strip() == 'sslModule   =   "extensions.keymap.keymap_objects"'
        and klines[n + 2] == "            commands   =   {"
    ]
    if len(at) != 1:
        raise SystemExit("keymap: EagleCamera section not found")
    for name, device, key in reversed(manifest["keymap_commands"]):
        cmd = [
            f"{name}   =   {{", '   sslModule   =   "ssl.classes.input_actions"', "   cmd   =   {",
            "      multiDeviceShortcuts   =   [", "         {", "            shortcuts   =   [",
            "               {", "                  keys   =   [", f"                     {key}",
            "                  ]", f'                  deviceType   =   "{device}"', "               }",
            "            ]", "         }", "      ]", "   }", '   __type   =   "InputActionHold"', "}",
        ]
        klines[at[0] + 3:at[0] + 3] = [" " * 15 + l for l in cmd]
    other_repl[KEYMAP] = "\r\n".join(klines).encode("utf-8")

    # Truck routing + AiTruckOnRoute marker
    tr = manifest.get("truck_routing", {})
    marker_tpl = None
    for n in zo_names:
        if n.startswith(TRUCKS) and "/base/" not in n and "/preview/" not in n and n.endswith(".cls"):
            t = zo.read(n).decode("utf-8", "replace")
            pm = t.find("prop_markers   =   {")
            if pm >= 0:
                mb = _find_block(t, "AiTruckOnRoute", pm)
                if mb:
                    marker_tpl = t[mb[0]:mb[1]]
                    break

    donors_map, need = {}, {}
    skip_p = tuple(tr.get("route_skip", []))
    for n in zo_names:
        parts = n[len(TRUCKS):].split("/")
        if not n.startswith(TRUCKS) or len(parts) != 2 or parts[1] != parts[0] + ".cls":
            continue
        truck = parts[0][len("auto_"):]
        if truck.startswith(("wheel_", "preview_", "trailer_")):
            continue
        text = zo.read(n).decode("utf-8", "replace")
        kind = text.split('truckType   =   "', 1)[1].split('"', 1)[0] if 'truckType   =   "' in text else None
        if kind is None:
            continue
        kind = "truck_light" if kind == "default" else kind
        routing = text.find("prop_route_following   =   {")
        if routing >= 0 and _find_block(text, "MOVE_BY_POINTS", routing):
            donors_map.setdefault(kind, []).append(truck)
        elif not truck.startswith(skip_p):
            need[truck] = kind

    def common(a, b):
        k = 0
        for x, y in zip(a.split("_"), b.split("_")):
            if x != y:
                break
            k += 1
        return k

    custom = tr.get("route_donors", {})
    for target, kind in sorted(need.items()):
        donor = custom.get(target) or max(sorted(donors_map[kind]), key=lambda d: common(target, d))
        donor_cls = zo.read(_truck_cls(donor)).decode("utf-8")
        ds, de = _find_block(donor_cls, "supportedBehivours", donor_cls.index("prop_route_following   =   {"))
        ms, me = _find_block(donor_cls[ds:de], "MOVE_BY_POINTS")
        move_base = donor_cls[ds + ms:ds + me]
        for path in (_truck_cls(target), _truck_cls(target, base=True)):
            if path not in zo_names:
                continue
            text = zo.read(path).decode("utf-8")
            if "prop_route_following   =   {" not in text:
                if "/base/" in path:
                    continue
                sso_path = path[:-len(".cls")] + "_replicated.sso"
                sso = zo.read(sso_path).decode("utf-8")
                if "RouteFollowingUnit" not in sso:
                    pos = sso.find("\r\n   TruckPhantomModeUnit   =   {")
                    if pos < 0:
                        pos = sso.index("\r\n}\r\nisUnsecureMigration")
                    sso = sso[:pos] + "\r\n   RouteFollowingUnit   =   {\r\n   }" + sso[pos:]
                other_repl[sso_path] = sso.encode("utf-8")
            rs, re_ = _find_block(text, "prop_truck_rb")
            rb = text[rs:re_]
            ts, te = _find_block(move_base, "truckSettings")
            settings = move_base[ts:te]
            for field in ("maxSteerSpeed", "backSteerSpeed"):
                k = f"\r\n      {field}   =   "
                val = rb.split(k, 1)[1].split("\r\n", 1)[0] if k in rb else "1"
                sl = [l for l in settings.split("\r\n") if l.strip().split(" ")[0] != field]
                sl.insert(-2, f"{' ' * 15}{field}   =   {val}")
                settings = "\r\n".join(sl)
            move = move_base[:ts] + settings + move_base[te:]
            if "prop_route_following   =   {" not in text:
                prop = f"   prop_route_following   =   {{\r\n      isBaseTruck   =   False\r\n      supportedBehivours   =   {{\r\n{move}\r\n      }}\r\n   }}\r\n"
                patched = text[:re_ + 2] + prop + text[re_ + 2:]
            else:
                bs, be = _find_block(text, "supportedBehivours", text.index("prop_route_following   =   {"))
                close = text.rfind("\r\n", bs, be - 1) + 2
                patched = text[:close] + move + "\r\n" + text[close:]
            if "/base/" not in path and marker_tpl and "AiTruckOnRoute   =   {" not in patched:
                pm = patched.find("prop_markers   =   {")
                if pm >= 0:
                    mb = _find_block(patched, "markers", pm)
                    if mb:
                        cl = patched.rfind("\r\n", mb[0], mb[1] - 1) + 2
                        patched = patched[:cl] + marker_tpl + "\r\n" + patched[cl:]
                else:
                    anc = _find_block(patched, "prop_route_following") or _find_block(patched, "prop_truck_rb")
                    if anc:
                        mblk = f"   prop_markers   =   {{\r\n      markers   =   {{\r\n{marker_tpl}\r\n      }}\r\n   }}\r\n"
                        patched = patched[:anc[1] + 2] + mblk + patched[anc[1] + 2:]
            other_repl[path] = patched.encode("utf-8")
    zo.close()
    print(f"other   prepared {len(other_repl)} patched files for default_other.pak")
    return (ssl_repl, ssl_add), (res_repl, res_add), other_repl


def ensure_prepared(game_dir, force=False):
    if not os.path.isdir(game_dir):
        raise SystemExit(f"ОШИБКА: папка игры не найдена: {game_dir}")
    modded = [is_pak_modded(n, os.path.join(game_dir, r)) for n, r in PAK_RELPATHS.items()]
    if any(x is None for x in modded):
        raise SystemExit("ОШИБКА: не все .pak-файлы найдены в папке игры.")
    if any(modded):
        if not all(os.path.isfile(os.path.join(BACKUP_DIR, n)) for n in PAK_RELPATHS):
            raise SystemExit("ОШИБКА: в игре уже стоит мод, а локальный .work/backup/ отсутствует. Сделайте проверку файлов в Steam.")
    else:
        same = all(files_same(os.path.join(game_dir, r), os.path.join(BACKUP_DIR, n)) for n, r in PAK_RELPATHS.items())
        if force or not same or not os.path.isfile(CLASSDB_PATH):
            refresh_from_game(game_dir)


def cmd_install(game_dir, force=False):
    if is_game_running():
        raise SystemExit("ОШИБКА: сначала закройте RoadCraft!")
    ensure_prepared(game_dir, force=force)
    manifest = load_manifest()
    (ssl_repl, ssl_add), (res_repl, res_add), other_repl = _compile_all_deltas(manifest)
    os.makedirs(BUILD_DIR, exist_ok=True)
    rebuild(os.path.join(BACKUP_DIR, "default_ssl.pak"), os.path.join(BUILD_DIR, "default_ssl.pak"), ssl_repl, ssl_add)
    rebuild(os.path.join(BACKUP_DIR, "resources.pak"), os.path.join(BUILD_DIR, "resources.pak"), res_repl, res_add)
    rebuild(os.path.join(BACKUP_DIR, "default_other.pak"), os.path.join(BUILD_DIR, "default_other.pak"), other_repl)
    for name, rel in PAK_RELPATHS.items():
        dst = os.path.join(game_dir, rel)
        shutil.copy2(os.path.join(BUILD_DIR, name), dst)
        open(dst + ".cache", "wb").write(pak_cache.build_cache(dst))
        print(f"Установлен {name} (+ .cache)")
    print("\nГотово! Route Autopilot установлен.")


def cmd_uninstall(game_dir):
    if is_game_running():
        raise SystemExit("ОШИБКА: сначала закройте RoadCraft!")
    modded = [is_pak_modded(n, os.path.join(game_dir, r)) for n, r in PAK_RELPATHS.items()]
    if not any(modded):
        print("Мод уже не установлен (в игре оригинальные файлы).")
        return
    for name, rel in PAK_RELPATHS.items():
        bp = os.path.join(BACKUP_DIR, name)
        if not os.path.isfile(bp):
            raise SystemExit(f"ОШИБКА: не найден {bp}. Восстановите игру через проверку файлов в Steam.")
        dst = os.path.join(game_dir, rel)
        shutil.copy2(bp, dst)
        shutil.copy2(bp + ".cache", dst + ".cache")
        print(f"Восстановлен оригинал {name}")
    print("\nГотово! Мод удалён.")


def cmd_export_manual(game_dir, out_dir, make_zip=True):
    ensure_prepared(game_dir, force=False)
    manifest = load_manifest()
    (ssl_repl, ssl_add), (res_repl, res_add), other_repl = _compile_all_deltas(manifest)

    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir, exist_ok=True)

    buckets = {
        "default_ssl.pak": {**ssl_repl, **ssl_add},
        "resources.pak": {**res_repl, **res_add},
        "default_other.pak": other_repl,
    }
    total = 0
    for pak_name, files in buckets.items():
        sub = pak_name[:-4]  # default_ssl, resources, default_other
        for rel, data in files.items():
            dst = os.path.join(out_dir, sub, rel.replace("/", os.sep))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            open(dst, "wb").write(data)
            total += 1

    manual_txt = (
        "Route Autopilot — Ручная установка (куски для .pak)\n"
        "===================================================\n\n"
        "ВНИМАНИЕ: перед заменой сделайте резервные копии default_ssl.pak, resources.pak и default_other.pak!\n"
        "Эти файлы собраны под конкретную версию игры — после патча игры их нужно пересобрать.\n\n"
        "1. Откройте архивы игры через 7-Zip или WinRAR (метод сжатия: БЕЗ СЖАТИЯ / Store):\n"
        "   - Содержимое папки default_ssl/   -> в root\\paks\\client\\default\\default_ssl.pak\n"
        "   - Содержимое папки resources/     -> в root\\paks\\client\\resources.pak\n"
        "   - Содержимое папки default_other/ -> в root\\paks\\client\\default\\default_other.pak\n\n"
        "2. ОБЯЗАТЕЛЬНО удалите .cache файлы (иначе игра вылетит при запуске):\n"
        "   - root\\paks\\client\\default\\default_ssl.pak.cache\n"
        "   - root\\paks\\client\\resources.pak.cache\n"
        "   - root\\paks\\client\\default\\default_other.pak.cache\n\n"
        "Рекомендуемый способ (быстрая загрузка + автообновление): использовать RoadCraft Mod Manager\n"
        "или автономный скрипт Install_RouteAutopilot.bat.\n"
    )
    open(os.path.join(out_dir, "MANUAL_INSTALL.txt"), "w", encoding="utf-8").write(manual_txt)
    print(f"\nЭкспортировано {total} файлов для ручной установки в: {out_dir}")

    if make_zip:
        zip_path = out_dir.rstrip("\\/") + ".zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for r, _, fns in os.walk(out_dir):
                for fn in fns:
                    fp = os.path.join(r, fn)
                    z.write(fp, os.path.relpath(fp, out_dir).replace("\\", "/"))
        print(f"Создан архив для Nexus / ручной установки: {zip_path} ({os.path.getsize(zip_path)/(1024*1024):.2f} МБ)")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(description="Автономный установщик Route Autopilot")
    p.add_argument("action", choices=["install", "uninstall", "export-manual"])
    p.add_argument("--game", default=find_game_dir(), help="Путь к папке RoadCraft")
    p.add_argument("--out", default=os.path.join(MOD_ROOT, "manual_pak_files"), help="Папка вывода для export-manual")
    p.add_argument("--force", action="store_true")
    args = p.parse_args()

    if args.action == "install":
        cmd_install(args.game, force=args.force)
    elif args.action == "uninstall":
        cmd_uninstall(args.game)
    elif args.action == "export-manual":
        cmd_export_manual(args.game, args.out)


if __name__ == "__main__":
    main()
