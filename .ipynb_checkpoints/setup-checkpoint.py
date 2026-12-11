"""Goose setup kit: connects a model to Goose without the model having to reason.

Security rules of this script:
- every value is checked against a fixed list or a strict pattern;
- commands run without a shell (argument lists), remote commands use only checked values;
- secrets (API key, sudo / SSH password) are asked in a local Windows window, never come
  through the chat, are never printed and never written to a file;
- configs are backed up before every change.
Run:  python -I setup.py --help
"""
import argparse, ctypes, datetime, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.request
from ctypes import wintypes
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
KIT = Path(__file__).resolve().parent
HOME = Path.home()
GOOSE_CFG = Path(os.environ.get("APPDATA", HOME / "AppData/Roaming")) / "Block/goose/config/config.yaml"
CLAUDE_SETTINGS = HOME / ".claude/settings.json"
CLAUDE_MODELS = ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"]
OPEN_MODEL_GB = {"qwen3:8b": 5.2, "gemma3:12b": 8.1, "llama3.1:8b": 4.9}   # Ollama library, download size
OPEN_MODELS = list(OPEN_MODEL_GB)
PS_API = "https://api.paperspace.com/v1"
PS_CRED = "goose-setup-kit/paperspace"
PS_USER = "paperspace"                      # default Linux user on Paperspace machines
PS_DISKS = [50, 100, 250, 500, 1000, 2000]
# Paperspace GPU machines: label, GPUs, VRAM per GPU (GB), USD/hour (docs, May 2026; xN without a
# published price is estimated as N x single and marked "≈"). Only labels the chosen OS template
# reports as available are ever offered.
PS_CATALOG = [
    ("P4000", 1, 8, 0.51, True), ("RTX4000", 1, 8, 0.56, True), ("A4000", 1, 16, 0.76, True),
    ("P5000", 1, 16, 0.78, True), ("RTX5000", 1, 16, 0.82, True), ("P6000", 1, 24, 1.10, True),
    ("A5000", 1, 24, 1.38, True), ("A6000", 1, 48, 1.89, True), ("V100", 1, 16, 2.30, True),
    ("V100-32G", 1, 32, 2.30, True), ("A100", 1, 40, 3.09, True), ("A100-80G", 1, 80, 3.18, True),
    ("H100", 1, 80, 5.95, True),
    ("A4000x2", 2, 16, 1.52, False), ("RTX5000x2", 2, 16, 1.64, False), ("P6000x2", 2, 24, 2.20, False),
    ("A5000x2", 2, 24, 2.76, False), ("A6000x2", 2, 48, 3.78, False), ("V100-32Gx2", 2, 32, 4.60, False),
    ("A4000x4", 4, 16, 3.04, False), ("A5000x4", 4, 24, 5.52, False), ("A6000x4", 4, 48, 7.56, False),
    ("A100x8", 8, 40, 24.72, True), ("A100-80Gx8", 8, 80, 25.44, True),
    ("H100x8", 8, 80, 47.60, True),
]
HF_RE = re.compile(r"^(?:https?://)?(?:www\.)?(?:huggingface\.co|hf\.co)/([A-Za-z0-9][A-Za-z0-9._-]{0,95})/"
                   r"([A-Za-z0-9][A-Za-z0-9._-]{0,95})(?:/[A-Za-z0-9._/-]*)?(?::([A-Za-z0-9._-]{1,40}))?/?$")
HF_SHORT_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,95})/([A-Za-z0-9][A-Za-z0-9._-]{0,95})(?::([A-Za-z0-9._-]{1,40}))?$")
SSH_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}@[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?$")
TUNNEL_PORT = 11435
log, warn = [], []


def say(msg=""):
    print(msg, flush=True)


def fail(msg):
    say(f"\n❌ ОСТАНОВЛЕНО: {msg}")
    sys.exit(1)


def run(args, timeout=600, check=True, quiet=False, stdin=None, env=None):
    exe = shutil.which(args[0])
    if not exe:
        fail(f"не найдена программа {args[0]}")
    r = subprocess.run([exe, *args[1:]], input=stdin, capture_output=quiet, text=True, timeout=timeout,
                       encoding="utf-8", errors="replace", env=env)
    if check and r.returncode != 0:
        fail(f"команда {' '.join(args[:3])} завершилась с ошибкой {r.returncode}"
             + (f":\n{(r.stderr or r.stdout).strip()[-800:]}" if quiet else ""))
    return r


def backup(path: Path):
    if path.exists():
        b = path.with_name(f"{path.name}.bak-{datetime.datetime.now():%Y%m%d-%H%M%S}")
        shutil.copy2(path, b)
        log.append(f"резервная копия: {b}")


def ask_secret(title, prompt):
    """Local password window. The value never reaches the chat, stdout or disk."""
    import tkinter as tk
    from tkinter import simpledialog
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    value = simpledialog.askstring(title, prompt, show="•", parent=root)
    root.destroy()
    if not value:
        fail("ввод отменён")
    return value.strip()


# ---------- Windows Credential Manager (where Goose keeps its secrets) ----------
class CREDENTIAL(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
                ("Comment", wintypes.LPWSTR), ("LastWritten", wintypes.FILETIME),
                ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
                ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR)]


GOOSE_CRED_TARGET, GOOSE_CRED_USER = "secrets.goose", "secrets"   # keyring-rs: "<user>.<service>"


def cred_read(target):
    """Text of a generic Windows credential (UTF-16, as keyring-rs stores it), or None."""
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    p = ctypes.POINTER(CREDENTIAL)()
    if not adv.CredReadW(target, 1, 0, ctypes.byref(p)):
        return None
    try:
        return bytes(p.contents.CredentialBlob[:p.contents.CredentialBlobSize]).decode("utf-16-le")
    finally:
        adv.CredFree(p)


def cred_write(target, user, text):
    blob = text.encode("utf-16-le")
    buf = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
    c = CREDENTIAL(Type=1, TargetName=target, CredentialBlobSize=len(blob),
                   CredentialBlob=ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)),
                   Persist=2, UserName=user)          # 1 = GENERIC, 2 = LOCAL_MACHINE persist
    if not ctypes.WinDLL("advapi32", use_last_error=True).CredWriteW(ctypes.byref(c), 0):
        fail("не удалось сохранить ключ в Диспетчер учётных данных Windows")


def goose_secrets_read():
    raw = cred_read(GOOSE_CRED_TARGET)
    if raw is None:
        return {}
    try:
        return json.loads(raw)
    except Exception:
        fail("хранилище секретов Goose в неизвестном формате — введите ключ вручную в Settings → Providers")


def goose_secret_set(name, value):
    data = goose_secrets_read()
    data[name] = value
    cred_write(GOOSE_CRED_TARGET, GOOSE_CRED_USER, json.dumps(data))


# ---------- Claude ----------
def ensure_npm_tool(cmd, package):
    if shutil.which(cmd):
        return
    if not shutil.which("npm"):
        fail("нет Node.js. Установите Node.js LTS с https://nodejs.org, откройте новое окно и повторите.")
    say(f"• Устанавливаю {package} …")
    run(["npm", "install", "-g", package], timeout=900)
    log.append(f"установлен {package}")
    if not shutil.which(cmd):
        fail(f"{cmd} установлен, но не виден в PATH. Перезапустите Goose и повторите.")


def claude_logged_in():
    r = run(["claude", "auth", "status"], timeout=60, check=False, quiet=True)
    try:
        return bool(json.loads(r.stdout).get("loggedIn"))
    except Exception:
        return False


def set_claude_settings(model, effort):
    s = json.loads(CLAUDE_SETTINGS.read_text(encoding="utf-8")) if CLAUDE_SETTINGS.exists() else {}
    backup(CLAUDE_SETTINGS)
    s["model"], s["effortLevel"] = model, effort
    for v in (s.get("modelSettings") or {}).values():   # per-model values override the global one
        if isinstance(v, dict) and "effortLevel" in v:
            v["effortLevel"] = effort
    CLAUDE_SETTINGS.parent.mkdir(parents=True, exist_ok=True)
    CLAUDE_SETTINGS.write_text(json.dumps(s, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    log.append(f"Claude Code: модель {model}, effort {effort}")


def setup_claude(a):
    if a.access == "subscription":
        ensure_npm_tool("claude", "@anthropic-ai/claude-code")
        ensure_npm_tool("claude-agent-acp", "@agentclientprotocol/claude-agent-acp")
        set_claude_settings(a.model, a.effort)
        logged = claude_logged_in()
        if not logged:
            warn.append("Вход в аккаунт Claude не выполнен: откройте терминал, выполните `claude` "
                        "и войдите через аккаунт Claude (это делается в браузере, ключ не нужен).")
        return "claude-acp", "current", {
            "Провайдер в Goose": "Claude Code (ACP)  [claude-acp]",
            "Модель в Goose": "current  (берётся из настроек Claude Code)",
            "Модель Claude": a.model, "Уровень рассуждения": a.effort,
            "Вход в аккаунт Claude": "выполнен ✅" if logged else "НЕ выполнен ❗",
        }, {}
    conn = {"Провайдер в Goose": "Anthropic  [anthropic]", "Модель": a.model,
            "Адрес API": "https://api.anthropic.com"}
    if a.connect == "yes":
        if "ANTHROPIC_API_KEY" in goose_secrets_read():
            conn["API-ключ"] = "уже сохранён в Goose (не менялся)"
        else:
            key = ask_secret("Ключ Anthropic", "Вставьте API-ключ Anthropic (sk-ant-…).\n"
                             "Он сохранится в Диспетчере учётных данных Windows и не попадёт в чат.")
            if not re.fullmatch(r"sk-ant-[A-Za-z0-9_-]{20,300}", key):
                fail("это не похоже на ключ Anthropic (должен начинаться с sk-ant-)")
            goose_secret_set("ANTHROPIC_API_KEY", key)
            del key
            conn["API-ключ"] = "сохранён в Диспетчере учётных данных Windows ✅"
            log.append("ключ Anthropic сохранён в хранилище Goose")
    else:
        conn["API-ключ"] = "не вводился (агент не подключается). При подключении: Settings → Providers → Anthropic"
    return "anthropic", a.model, conn, {}


# ---------- model name ----------
def resolve_open_model(a):
    """Ollama library name, or a Hugging Face GGUF repo as hf.co/<user>/<repo>[:quant]."""
    if a.model != "huggingface":
        return a.model, OPEN_MODEL_GB[a.model]
    link = a.hf_link.strip()
    m = HF_RE.match(link) or HF_SHORT_RE.match(link)
    if not m:
        fail("ссылка Hugging Face должна быть вида https://huggingface.co/<автор>/<модель> "
             "(можно добавить :Q4_K_M — квантование)")
    user, repo, quant = m.groups()
    say(f"• Проверяю репозиторий {user}/{repo} на Hugging Face …")
    try:
        with urllib.request.urlopen(f"https://huggingface.co/api/models/{user}/{repo}", timeout=20) as r:
            info = json.load(r)
    except urllib.error.HTTPError as e:
        fail(f"Hugging Face ответил {e.code}: репозиторий не найден или закрыт (gated/private). "
             "Для закрытых моделей добавьте ключ Ollama в настройки Hugging Face (Settings → SSH keys).")
    except Exception as e:
        fail(f"нет связи с Hugging Face: {e}")
    ggufs = [s["rfilename"] for s in info.get("siblings", []) if s["rfilename"].lower().endswith(".gguf")]
    if not ggufs:
        fail("в репозитории нет файлов GGUF — Ollama не сможет их запустить. "
             "Найдите GGUF-версию этой модели (обычно у авторов bartowski, unsloth, mradermacher).")
    if quant and not any(quant.lower() in g.lower() for g in ggufs):
        fail(f"квантования {quant} в репозитории нет. Есть: " + ", ".join(sorted(ggufs))[:600])
    name = f"hf.co/{user}/{repo}" + (f":{quant}" if quant else "")
    size = hf_gguf_size(user, repo, quant)
    log.append(f"Hugging Face: {user}/{repo}, файлов GGUF: {len(ggufs)}, размер весов ≈ {size:.1f} ГБ")
    return name, size


def hf_gguf_size(user, repo, quant):
    """GB of the GGUF file(s) Ollama will pull: the given quant, else Q4_K_M (Ollama's default), else the smallest."""
    try:
        with urllib.request.urlopen(f"https://huggingface.co/api/models/{user}/{repo}/tree/main?recursive=true",
                                    timeout=30) as r:
            files = [(f["path"], f.get("size", 0)) for f in json.load(r)
                     if f.get("path", "").lower().endswith(".gguf") and "mmproj" not in f["path"].lower()]
    except Exception:
        return 8.0                                    # unknown: assume a typical 7-8B Q4 model
    for want in ([quant] if quant else []) + ["Q4_K_M"]:
        hit = [s for p, s in files if want.lower() in p.lower()]
        if hit:
            return sum(hit) / 1e9                     # split files (-00001-of-0000N) are summed
    return min((s for _, s in files), default=8e9) / 1e9


# ---------- Ollama: local ----------
def ollama_up(base):
    try:
        with urllib.request.urlopen(f"{base}/api/tags", timeout=5) as r:
            return [m["name"] for m in json.load(r).get("models", [])]
    except Exception:
        return None


def setup_ollama_local(a, model):
    if not shutil.which("ollama"):
        say("• Ollama не найдена — устанавливаю через winget …")
        if not shutil.which("winget"):
            fail("нет winget. Установите Ollama с https://ollama.com/download и повторите.")
        run(["winget", "install", "--id", "Ollama.Ollama", "-e", "--silent",
             "--accept-package-agreements", "--accept-source-agreements"], timeout=1800)
        local_bin = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/Ollama"
        os.environ["PATH"] += os.pathsep + str(local_bin)
        if not shutil.which("ollama"):
            fail("Ollama установлена, но не видна. Перезапустите Goose и повторите.")
        log.append("установлена Ollama (winget)")
    base = "http://127.0.0.1:11434"
    if ollama_up(base) is None:
        say("• Запускаю сервер Ollama …")
        subprocess.Popen([shutil.which("ollama"), "serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
        for _ in range(30):
            if ollama_up(base) is not None:
                break
            time.sleep(1)
        else:
            fail("сервер Ollama не запустился на 127.0.0.1:11434")
    say(f"• Загружаю модель {model} (может занять время) …")
    run(["ollama", "pull", model], timeout=7200)
    log.append(f"Ollama: модель {model} готова на этом компьютере")
    h = os.environ.get("OLLAMA_HOST", "")
    if "0.0.0.0" in h:
        warn.append("OLLAMA_HOST=0.0.0.0: Ollama доступна всей сети без пароля. Уберите переменную, если это не нужно.")
    return "ollama", model, {"Провайдер в Goose": "Ollama  [ollama]", "Адрес": "http://localhost:11434",
                             "Модель": model, "Ключ": "не нужен (сервер слушает только этот компьютер)"}, \
        {"OLLAMA_HOST": "http://localhost:11434"}


# ---------- Ollama: remote over SSH ----------
def ssh_base(a):
    target, _, port = a.ssh_target.partition(":")
    return ["ssh", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new"] + \
        (["-p", port] if port else []), target


def ssh(a, remote_cmd, timeout=60, check=True, stdin=None):
    base, target = ssh_base(a)
    return run([*base, "-o", "BatchMode=yes", target, remote_cmd], timeout=timeout, check=check,
               quiet=True, stdin=stdin)


def ssh_bootstrap_key(a):
    """One password login (asked in a local window) to install this PC's SSH key on the server."""
    pub = local_pub_key()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+( [A-Za-z0-9._@-]+)?", pub):
        fail("неожиданный формат ключа ~/.ssh/id_ed25519.pub")
    pw = ask_secret("Пароль SSH", f"Пароль для {a.ssh_target}.\nНужен один раз, чтобы установить SSH-ключ; "
                                  "дальше вход будет по ключу. Пароль не сохраняется.")
    tmp = Path(tempfile.mkdtemp())
    helper = tmp / "askpass.cmd"
    helper.write_text(f'@"{sys.executable}" -I -c "import os;print(os.environ[\'KIT_SSH_PW\'])"\r\n', encoding="utf-8")
    env = dict(os.environ, SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE="force", DISPLAY=":0", KIT_SSH_PW=pw)
    base, target = ssh_base(a)
    try:
        r = run([*base, "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", target,
                 "umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; "
                 f"grep -qxF '{pub}' ~/.ssh/authorized_keys || echo '{pub}' >> ~/.ssh/authorized_keys"],
                timeout=60, check=False, quiet=True, env=env)   # pub is pattern-checked: no quotes
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        del pw, env
    if r.returncode != 0:
        fail(f"вход по паролю на {a.ssh_target} не удался (неверный пароль или вход по паролю на сервере запрещён).")
    log.append(f"SSH-ключ этого компьютера добавлен на {a.ssh_target}")


def remote_root_prefix(a):
    """'' if root, 'sudo -n ' if passwordless sudo, else asks the sudo password -> ('sudo -S -p "" ', pw)."""
    if ssh(a, "id -u", check=False).stdout.strip() == "0":
        return "", None
    if ssh(a, "sudo -n true", check=False).returncode == 0:
        return "sudo -n ", None
    pw = ask_secret("Пароль sudo", f"Пароль sudo на {a.ssh_target} — нужен для установки Ollama.\nНе сохраняется.")
    if ssh(a, "sudo -S -p '' true", check=False, stdin=pw + "\n").returncode != 0:
        fail("неверный пароль sudo или у пользователя нет прав sudo")
    return "sudo -S -p '' ", pw


def ensure_gpu_driver(a, prefix, pw):
    """Plain Ubuntu has no NVIDIA driver: Ollama's installer adds it, but it loads only after a reboot."""
    has_gpu = ssh(a, "lspci 2>/dev/null | grep -qi nvidia", check=False).returncode == 0
    if not has_gpu or ssh(a, "nvidia-smi -L", check=False).returncode == 0:
        return
    say("• Драйвер NVIDIA установлен, перезагружаю сервер, чтобы он заработал (1–3 минуты) …")
    ssh(a, f"{prefix}reboot", check=False, stdin=(pw + "\n") if pw else None, timeout=30)
    time.sleep(20)
    for _ in range(30):
        if ssh(a, "nvidia-smi -L", check=False).returncode == 0:
            log.append("драйвер NVIDIA работает, видеокарта видна")
            return
        time.sleep(10)
    warn.append("Видеокарта на сервере не определилась (nvidia-smi не работает): модель будет работать на CPU, "
                "очень медленно. Проверьте драйвер командой nvidia-smi на сервере.")


def setup_ollama_remote(a, model):
    if not a.ssh_target:
        fail("для удалённого сервера нужен ssh_target вида user@host (можно user@host:порт)")
    if not shutil.which("ssh"):
        fail("нет клиента OpenSSH (Параметры → Приложения → Дополнительные компоненты → Клиент OpenSSH)")
    if ssh(a, "echo ok", check=False).returncode != 0:
        say("• Вход по SSH-ключу не прошёл — настрою ключ (один раз спрошу пароль в отдельном окне) …")
        ssh_bootstrap_key(a)
        if ssh(a, "echo ok", check=False).returncode != 0:
            fail("ключ добавлен, но вход по ключу не работает — проверьте настройки sshd на сервере")
    if ssh(a, "uname -s", check=False).stdout.strip() != "Linux":
        fail("автоустановка поддерживает только Linux-серверы")
    if ssh(a, "command -v ollama", check=False).returncode != 0:
        say("• На сервере нет Ollama — устанавливаю официальным скриптом с ollama.com …")
        prefix, pw = remote_root_prefix(a)
        if ssh(a, "command -v curl", check=False).returncode != 0:
            fail("на сервере нет curl. Установите его (например: sudo apt install curl) и повторите.")
        r = ssh(a, f"curl -fsSL https://ollama.com/install.sh -o /tmp/ollama-install.sh && "
                   f"{prefix}sh /tmp/ollama-install.sh; rc=$?; rm -f /tmp/ollama-install.sh; exit $rc",
                timeout=1800, check=False, stdin=(pw + "\n") if pw else None)
        if r.returncode != 0:
            fail("установка Ollama на сервере не удалась:\n" + (r.stderr or r.stdout).strip()[-800:])
        log.append(f"Ollama установлена на {a.ssh_target}")
        ensure_gpu_driver(a, prefix, pw)
        del pw
    say(f"• Загружаю модель {model} на сервер (может занять время) …")
    ssh(a, f"ollama pull '{model}'", timeout=7200)        # model is pattern-checked: no quotes inside
    log.append(f"Ollama на {a.ssh_target}: модель {model} готова")
    listen = ssh(a, "ss -ltn 2>/dev/null | grep ':11434 ' || true", check=False).stdout
    if re.search(r"(0\.0\.0\.0|\[::\]|\*):11434", listen):
        warn.append("Ollama на сервере открыта в сеть (0.0.0.0:11434) без пароля! Задайте на сервере "
                    "OLLAMA_HOST=127.0.0.1 или закройте порт 11434 файрволом — подключение идёт через SSH-туннель.")
    base, target = ssh_base(a)
    tunnel = [*base, "-N", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
              "-o", "ServerAliveInterval=30", "-L", f"{TUNNEL_PORT}:127.0.0.1:11434", target]
    conn = {"Провайдер в Goose": "Ollama  [ollama]", "Адрес": f"http://localhost:{TUNNEL_PORT}  (через SSH-туннель)",
            "Модель": model, "Сервер": a.ssh_target, "Ключ": "не нужен (доступ защищён SSH)",
            "Команда туннеля": " ".join(tunnel)}
    if a.connect == "yes" and ollama_up(f"http://127.0.0.1:{TUNNEL_PORT}") is None:
        p = subprocess.Popen([shutil.which("ssh"), *tunnel[1:]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
        conn["Туннель запущен"] = f"PID {p.pid} (остановить: taskkill /PID {p.pid}); после перезагрузки ПК запустите команду туннеля снова"
    return "ollama", model, conn, {"OLLAMA_HOST": f"http://localhost:{TUNNEL_PORT}"}


# ---------- Paperspace ----------
def ps_key(ask=True):
    key = cred_read(PS_CRED)
    if key or not ask:
        return key
    key = ask_secret("Ключ Paperspace API", "Вставьте API-ключ Paperspace\n(console.paperspace.com → Team settings → API keys).\n"
                                            "Он сохранится в Диспетчере учётных данных Windows и не попадёт в чат.")
    if not re.fullmatch(r"[A-Za-z0-9._-]{16,200}", key):
        fail("это не похоже на ключ Paperspace API")
    ps_api("GET", "/machines?limit=1", key=key)        # fails with a clear message on a wrong key
    cred_write(PS_CRED, "paperspace", key)
    log.append("ключ Paperspace сохранён в Диспетчере учётных данных Windows")
    return key


def ps_api(method, path, body=None, key=None):
    key = key or ps_key()
    req = urllib.request.Request(PS_API + path, method=method, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                                          "User-Agent": "goose-setup-kit"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            txt = r.read().decode("utf-8", "replace")
            return json.loads(txt) if txt.strip() else {}
    except urllib.error.HTTPError as e:
        msg = e.read().decode("utf-8", "replace")[:400]
        if e.code in (401, 403):
            fail(f"Paperspace отказал в доступе ({e.code}): неверный ключ или нет прав (создавать машины может "
                 f"только администратор команды). Удалить сохранённый ключ: cmdkey /delete:{PS_CRED}")
        fail(f"Paperspace API {method} {path.split('?')[0]} → {e.code}: {msg}")
    except Exception as e:
        fail(f"нет связи с Paperspace API: {e}")


def norm(label):
    return re.sub(r"[^a-z0-9]", "", label.lower())


def ps_templates():
    """Plain Ubuntu templates, best first (22.04, then newer, then older).

    ML-in-a-Box is skipped on purpose: it is offered only on A100-80G / H100, so preferring it
    would hide every cheap GPU. Ollama's installer adds the NVIDIA driver on plain Ubuntu itself."""
    items, after = [], None
    for _ in range(10):
        page = ps_api("GET", "/os-templates?limit=120" + (f"&after={after}" if after else ""))
        items += page.get("items", [])
        after = page.get("nextPage")
        if not page.get("hasMore") or not after:
            break
    def plain_ubuntu(t):
        text = (t.get("name", "") + " " + t.get("operatingSystemLabel", "")).lower()
        return "ubuntu" in text and not re.search(r"ml.?in.?a.?box|machine learning", text)
    def score(t):
        n = (t.get("name", "") + " " + t.get("operatingSystemLabel", "")).lower()
        return ("22.04" in n) * 4 + ("24.04" in n) * 3 + ("20.04" in n) * 2 + ("server" in n)
    tpls = sorted((t for t in items if plain_ubuntu(t)), key=score, reverse=True)
    if not tpls:
        fail("в Paperspace не найден ни один шаблон обычного Ubuntu")
    return tpls


def ps_candidates(templates, need_gb):
    """Cheapest fitting machines; each row carries the best plain-Ubuntu template that offers it."""
    avail = {}                                          # norm(label) -> (real label, template)
    for t in templates:                                 # templates come best first: keep the first offer
        for m in t.get("availableMachineTypes", []):
            if m.get("isAvailable"):
                avail.setdefault(norm(m["machineTypeLabel"]), (m["machineTypeLabel"], t))
    rows = []
    for label, n, vram, price, exact in PS_CATALOG:
        hit = avail.get(norm(label))
        if hit and n * vram >= need_gb:
            rows.append({"label": hit[0], "template": hit[1], "gpus": n, "vram": vram, "total": n * vram,
                         "price": price, "exact": exact})
    # cheapest first; on equal price the one with more memory (longer context, room to grow)
    rows.sort(key=lambda r: (r["price"], -r["total"]))
    return rows[:10], {k: v for k, v in avail.items()}


def ps_choose_window(rows, model, need_gb, hours, pub_key):
    import tkinter as tk
    root = tk.Tk()
    root.title("Paperspace: выбор машины (платно)")
    root.attributes("-topmost", True)
    tk.Label(root, justify="left", font=("Segoe UI", 10),
             text=f"Модель: {model}\nНужно видеопамяти: ≈ {need_gb:.0f} ГБ. Самые выгодные подходящие машины "
                  f"(★ — лучшая цена).\nДвойной щелчок по строке — машина сразу создаётся (оплата почасовая).\n"
                  f"Выключится сама через {hours} ч. Esc — отмена.").pack(padx=12, pady=(12, 6), anchor="w")
    lb = tk.Listbox(root, width=78, height=len(rows), font=("Consolas", 10), activestyle="dotbox")
    for i, r in enumerate(rows):
        lb.insert("end", f"{'★' if i == 0 else ' '} {r['label']:<12} {r['gpus']}×{r['vram']:>2} ГБ = {r['total']:>3} ГБ  "
                         f"{'≈' if not r['exact'] else ' '}${r['price']:.2f}/ч  (${r['price'] * 24:.0f}/сутки)")
    lb.selection_set(0)
    lb.pack(padx=12)
    tk.Label(root, justify="left", fg="#555", font=("Segoe UI", 9),
             text="Вход на машину идёт по SSH-ключу вашего аккаунта Paperspace (Account → SSH Keys).\n"
                  "Если ключ этого ПК там ещё не добавлен — скопируйте его кнопкой и добавьте до создания.\n"
                  "Иначе понадобится пароль, который Paperspace пришлёт на почту.").pack(padx=12, pady=6, anchor="w")
    out = {}
    def copy_key():
        root.clipboard_clear(); root.clipboard_append(pub_key)
    def ok():
        sel = lb.curselection()
        if sel:
            out["row"] = rows[sel[0]]
        root.destroy()
    # choosing IS the confirmation: double-click or Enter on a row creates that machine at once
    lb.bind("<Double-Button-1>", lambda _e: ok())
    lb.bind("<Return>", lambda _e: ok())
    root.bind("<Escape>", lambda _e: root.destroy())
    lb.focus_set()
    bar = tk.Frame(root); bar.pack(pady=(0, 12))
    tk.Button(bar, text="Скопировать SSH-ключ", command=copy_key).pack(side="left", padx=4)
    tk.Button(bar, text="Создать выбранную", command=ok, default="active").pack(side="left", padx=4)
    tk.Button(bar, text="Отмена", command=root.destroy).pack(side="left", padx=4)
    root.mainloop()
    return out.get("row")


def local_pub_key():
    key = HOME / ".ssh/id_ed25519"
    if not key.exists():
        key.parent.mkdir(exist_ok=True)
        run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(key)], quiet=True)
        log.append(f"создан SSH-ключ {key}")
    return key.with_suffix(".pub").read_text(encoding="utf-8").strip()


def setup_paperspace(a, model, size_gb):
    need = size_gb * 1.2 + 2                     # weights + KV cache / CUDA overhead
    ps_key()
    rows, avail = ps_candidates(ps_templates(), need)
    names = ", ".join(sorted(v[0] for v in avail.values()))
    say(f"• Нужно видеопамяти ≈ {need:.0f} ГБ")
    if a.machine_type != "auto":
        hit = avail.get(norm(a.machine_type))
        if not hit:
            fail(f"тип машины {a.machine_type} недоступен на обычном Ubuntu. Доступны: {names}")
        row = next((r for r in rows if norm(r["label"]) == norm(a.machine_type)), None) or \
            {"label": hit[0], "template": hit[1], "price": None, "total": None}
    else:
        if not rows:
            fail(f"нет доступной машины с ≥ {need:.0f} ГБ видеопамяти. Возьмите квантование поменьше "
                 f"(например :Q4_K_M) или модель меньше. Доступны: {names}")
        say("\nЛучшие варианты под эту модель:")
        for i, r in enumerate(rows, 1):
            say(f"  {i:>2}. {r['label']:<12} {r['total']:>3} ГБ  {'≈' if not r['exact'] else ''}${r['price']:.2f}/ч")
        say("• Выберите машину в открывшемся окне …")
        row = ps_choose_window(rows, model, need, a.auto_shutdown, local_pub_key())
        if not row:
            fail("создание машины отменено — ничего не создано и не оплачено")
    tpl = row["template"]
    say(f"• Шаблон ОС: {tpl.get('name')}")
    disk = next(d for d in PS_DISKS if d >= max(size_gb * 1.5 + 30, tpl.get("defaultSizeGb") or 50))
    name = "goose-" + re.sub(r"[^a-z0-9]+", "-", model.split("/")[-1].lower()).strip("-")[:30] + \
        datetime.datetime.now().strftime("-%m%d%H%M")
    say(f"• Создаю машину {row['label']} ({disk} ГБ диска, регион {a.region}) …")
    res = ps_api("POST", "/machines", {
        "name": name, "machineType": row["label"], "templateId": tpl["id"], "diskSize": disk,
        "region": a.region, "publicIpType": "dynamic", "startOnCreate": True,
        "autoShutdownEnabled": True, "autoShutdownTimeout": int(a.auto_shutdown), "autoShutdownForce": True,
        "emailPassword": True})
    mid = (res.get("data") or res).get("id")
    if not mid:
        fail(f"Paperspace не вернул id машины: {str(res)[:300]}")
    log.append(f"Paperspace: создана машина {name} (id {mid}, {row['label']}"
               + (f", ${row['price']:.2f}/ч" if row.get("price") else "") + f", автовыключение через {a.auto_shutdown} ч)")
    say("• Жду, пока машина запустится (обычно 2–10 минут) …")
    ip, last = None, ""
    for _ in range(80):
        m = ps_api("GET", f"/machines/{mid}")
        state = str(m.get("state", "")).lower()
        if state != last:
            say(f"  состояние: {state}")
            last = state
        if state == "ready" and m.get("publicIp"):
            ip = m["publicIp"]
            break
        time.sleep(15)
    if not ip:
        fail(f"машина {mid} не стала готовой за 20 минут. Проверьте её в console.paperspace.com; "
             f"удалить: python -I \"{KIT / 'setup.py'}\" --paperspace-delete {mid}")
    a.ssh_target = f"{PS_USER}@{ip}"
    for _ in range(18):                            # sshd comes up a little after "ready"
        r = ssh(a, "true", check=False)
        if r.returncode == 0 or "permission denied" in (r.stderr or "").lower():
            break                                  # reachable (a missing key is handled by setup_ollama_remote)
        time.sleep(10)
    provider, gmodel, conn, extra = setup_ollama_remote(a, model)
    watched = a.idle_delete != "off" and install_idle_watchdog(a, mid, a.idle_delete)
    conn.update({"Paperspace машина": f"{name}  (id {mid}, {row['label']})",
                 "Остановить (не платить за GPU)": f"python -I \"{KIT / 'setup.py'}\" --paperspace-stop {mid}",
                 "Удалить совсем": f"python -I \"{KIT / 'setup.py'}\" --paperspace-delete {mid}",
                 "Автовыключение": f"через {a.auto_shutdown} ч после запуска",
                 "Автоудаление": f"через {a.idle_delete} ч без запросов к модели (вместе с диском и моделью)"
                                 if watched else "выключено"})
    warn.append("Пока машина Paperspace включена, идёт почасовая оплата. Выключенная машина платит только за диск.")
    return provider, gmodel, conn, extra


# ---------- Share: HTTPS proxy with per-person keys ----------
SHARE_DIR = Path(os.environ.get("LOCALAPPDATA", HOME / "AppData/Local")) / "goose-setup-kit/shares"
SHARE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

SHARE_AUTH_PY = r'''#!/usr/bin/env python3
# goose-share token check for nginx auth_request: 200 + X-GK-User for a known key, else 401.
# Only SHA-256 hashes of keys are stored; comparison is constant-time.
import hashlib, hmac, http.server, json, os
F = "/etc/goose-share/tokens.json"          # {"<sha256 hex>": "<name>"}
C = {"m": None, "d": {}}
def tokens():
    try:
        m = os.stat(F).st_mtime_ns
        if m != C["m"]:
            with open(F) as f:
                C["d"] = {k: v for k, v in json.load(f).items() if len(k) == 64}
            C["m"] = m
    except Exception:
        C["d"] = {}
    return C["d"]
class H(http.server.BaseHTTPRequestHandler):
    def check(self):
        a = self.headers.get("Authorization", "")
        tok = a[7:].strip() if a[:7].lower() == "bearer " else ""
        h = hashlib.sha256(tok.encode()).hexdigest()
        user = None
        for k, v in tokens().items():
            if hmac.compare_digest(k, h) and tok:
                user = v
        self.send_response(200 if user else 401)
        if user:
            self.send_header("X-GK-User", user)
        self.send_header("Content-Length", "0")
        self.end_headers()
    do_GET = do_POST = do_HEAD = check
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", 9101), H).serve_forever()
'''

SHARE_AUTH_UNIT = '''[Unit]
Description=goose-setup-kit share: key check
After=network.target

[Service]
User=goose-share
Group=goose-share
ExecStart=/usr/bin/python3 -I /usr/local/lib/goose-share/auth.py
Restart=always
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
CapabilityBoundingSet=
SystemCallArchitectures=native
SystemCallFilter=@system-service
MemoryMax=64M
TasksMax=64

[Install]
WantedBy=multi-user.target
'''

SHARE_NGINX = r'''# goose-setup-kit: HTTPS proxy in front of Ollama
limit_req_zone $binary_remote_addr zone=gk_ip:10m rate=120r/m;
limit_req_zone $http_authorization zone=gk_tok:10m rate=30r/m;
limit_conn_zone $http_authorization zone=gk_conn:10m;
limit_req_status 429;
limit_conn_status 429;
log_format gk '$remote_addr $gk_user [$time_local] "$request" $status $body_bytes_sent $request_time';

server {
    listen 80;
    listen [::]:80;
    server_name __HOST__;
    server_tokens off;
    location /.well-known/acme-challenge/ { root /var/www/goose-acme; }
    location / { return 301 https://$host$request_uri; }
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name __HOST__;
    server_tokens off;

    ssl_certificate     /etc/letsencrypt/live/__HOST__/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/__HOST__/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Cache-Control "no-store" always;

    client_max_body_size 8m;
    client_body_timeout 30s;
    client_header_timeout 15s;
    keepalive_timeout 30s;
    send_timeout 600s;
    access_log /var/log/nginx/goose-share.log gk;
    limit_req zone=gk_ip burst=30 nodelay;

    location = /_gk_auth {
        internal;
        proxy_pass http://127.0.0.1:9101;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Authorization $http_authorization;
    }

    # only model requests; everything else (pull, delete, create, copy, push, ...) is 404
    location ~ ^/(v1/(chat/completions|completions|embeddings|models)|api/(chat|generate|embed|embeddings|tags))$ {
        limit_except GET POST { deny all; }
        auth_request /_gk_auth;
        auth_request_set $gk_user $upstream_http_x_gk_user;
        limit_req zone=gk_ip burst=30 nodelay;
        limit_req zone=gk_tok burst=10 nodelay;
        limit_conn gk_conn 4;
        proxy_pass http://127.0.0.1:11434;
        proxy_http_version 1.1;
        proxy_set_header Host 127.0.0.1:11434;
        proxy_set_header Authorization "";
        proxy_set_header Origin "";
        proxy_set_header X-Forwarded-For "";
        proxy_hide_header X-GK-User;
        proxy_buffering off;
        proxy_read_timeout 600s;
    }

    location / { return 404; }
}
'''

SHARE_INSTALL_SH = r'''set -eu
export DEBIAN_FRONTEND=noninteractive
step() { echo "GK_STEP $*"; }
# refuse to touch a server that already serves other sites
if [ -d /etc/nginx/sites-enabled ] && ls /etc/nginx/sites-enabled | grep -vqxE 'default|goose-share'; then
  echo "GK_FAIL nginx на сервере уже обслуживает другие сайты — не трогаю его"; exit 3; fi
if ss -ltnp 2>/dev/null | grep -E ':(80|443) ' | grep -vq nginx; then
  echo "GK_FAIL порты 80/443 заняты другой программой"; exit 3; fi

step packages
apt-get -o DPkg::Lock::Timeout=600 update -qq
apt-get -o DPkg::Lock::Timeout=600 install -y -qq nginx certbot fail2ban ufw unattended-upgrades python3 >/dev/null

step firewall
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow __SSHPORT__/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null

step certificate
install -d -m 755 /var/www/goose-acme
rm -f /etc/nginx/sites-enabled/default
cat > /etc/nginx/sites-available/goose-share <<'GKEOF'
server {
    listen 80;
    listen [::]:80;
    server_tokens off;
    location /.well-known/acme-challenge/ { root /var/www/goose-acme; }
    location / { return 404; }
}
GKEOF
ln -sf /etc/nginx/sites-available/goose-share /etc/nginx/sites-enabled/goose-share
nginx -t -q && systemctl reload nginx
HOST=""
for H in __HOSTS__; do
  if certbot certonly --webroot -w /var/www/goose-acme -d "$H" --non-interactive --agree-tos \
       --register-unsafely-without-email --quiet; then HOST="$H"; break; fi
done
[ -n "$HOST" ] || { echo "GK_FAIL не удалось получить HTTPS-сертификат (порт 80 закрыт снаружи или лимит Let's Encrypt)"; exit 4; }

step key-check-service
id goose-share >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin goose-share
install -d -m 750 -o root -g goose-share /etc/goose-share
install -d -m 755 /usr/local/lib/goose-share
cat > /usr/local/lib/goose-share/auth.py <<'GKEOF'
__AUTHPY__
GKEOF
chmod 644 /usr/local/lib/goose-share/auth.py
cat > /etc/goose-share/tokens.json <<'GKEOF'
__TOKENS__
GKEOF
chown root:goose-share /etc/goose-share/tokens.json; chmod 640 /etc/goose-share/tokens.json
cat > /etc/systemd/system/goose-share-auth.service <<'GKEOF'
__AUTHUNIT__
GKEOF
systemctl daemon-reload
systemctl enable --now goose-share-auth.service >/dev/null 2>&1
systemctl restart goose-share-auth.service

step proxy
cat > /etc/nginx/sites-available/goose-share <<'GKEOF'
__NGINX__
GKEOF
sed -i "s/__HOST__/$HOST/g" /etc/nginx/sites-available/goose-share
nginx -t -q && systemctl reload nginx

step fail2ban
cat > /etc/fail2ban/filter.d/goose-share.conf <<'GKEOF'
[Definition]
failregex = ^<HOST> \S* \[[^\]]+\] "[^"]*" (401|403)
GKEOF
cat > /etc/fail2ban/jail.d/goose-share.conf <<'GKEOF'
[goose-share]
enabled  = true
port     = http,https
filter   = goose-share
logpath  = /var/log/nginx/goose-share.log
maxretry = 10
findtime = 10m
bantime  = 1h

[sshd]
enabled = true
GKEOF
touch /var/log/nginx/goose-share.log
systemctl enable fail2ban >/dev/null 2>&1; systemctl restart fail2ban

step ssh-hardening
cat > /etc/ssh/sshd_config.d/00-goose-hardening.conf <<'GKEOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
GKEOF
if sshd -t; then systemctl reload ssh 2>/dev/null || systemctl reload sshd; else rm -f /etc/ssh/sshd_config.d/00-goose-hardening.conf; fi

step auto-updates
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades

echo "GK_HOST=$HOST"
'''


def share_hosts(ip):
    return [f"{ip.replace('.', '-')}.sslip.io", f"{ip}.nip.io"]


def share_public_ip(a):
    import ipaddress, socket
    host = a.ssh_target.split("@", 1)[1].split(":")[0]
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        fail(f"не удалось определить IP сервера {host}")
    if not ipaddress.ip_address(ip).is_global:
        fail(f"у сервера нет публичного IP ({ip}) — делиться моделью через интернет нельзя")
    return ip


def share_new_tokens(names):
    import secrets, hashlib
    out = []
    for n in names:
        tok = "gk_" + secrets.token_urlsafe(32)
        out.append((n, tok, hashlib.sha256(tok.encode()).hexdigest()))
    return out


def share_state_path(host):
    return SHARE_DIR / f"{host}.json"


def share_push_tokens(a, users):
    """users: {name: sha256}. Rewrites the server's hash file (picked up without a restart)."""
    body = json.dumps({h: n for n, h in users.items()}, indent=1)
    prefix, pw = remote_root_prefix(a)
    cmd = (f"{prefix}sh -c 'cat > /etc/goose-share/tokens.json.new && chown root:goose-share "
           f"/etc/goose-share/tokens.json.new && chmod 640 /etc/goose-share/tokens.json.new && "
           f"mv /etc/goose-share/tokens.json.new /etc/goose-share/tokens.json'")
    r = ssh(a, cmd, check=False, stdin=((pw + "\n") if pw else "") + body + "\n")
    del pw
    if r.returncode != 0:
        fail("не удалось обновить ключи на сервере: " + (r.stderr or "").strip()[-300:])


def share_show_window(url, model, issued):
    """Keys for friends: shown once in a local window with copy buttons; never printed or saved."""
    import tkinter as tk
    root = tk.Tk()
    root.title("Доступ к модели: ключи для людей")
    root.attributes("-topmost", True)
    tk.Label(root, justify="left", font=("Segoe UI", 10), text=(
        f"Адрес: {url}\nМодель: {model}\n\nКаждому человеку — свой ключ. Передайте его лично (не в общий чат).\n"
        "Ключи показываются ОДИН раз и нигде не сохраняются. Потеряли — выдайте новый.")).pack(padx=12, pady=10, anchor="w")
    for name, tok, _ in issued:
        f = tk.Frame(root); f.pack(fill="x", padx=12, pady=2)
        tk.Label(f, text=f"{name}:", width=14, anchor="w", font=("Segoe UI", 10, "bold")).pack(side="left")
        text = (f"Адрес (OpenAI-совместимый): {url}/v1\nКлюч: {tok}\nМодель: {model}\n"
                f"Goose: Settings → Models → Configure providers → Add custom provider → "
                f"тип OpenAI Compatible, адрес {url}/v1/chat/completions, ключ выше, модель {model}")
        tk.Button(f, text="Скопировать доступ", command=lambda t=text: (root.clipboard_clear(), root.clipboard_append(t))
                  ).pack(side="left")
    tk.Button(root, text="Готово", command=root.destroy).pack(pady=10)
    root.mainloop()


def setup_share(a, model, names):
    ip = share_public_ip(a)
    issued = share_new_tokens(names)
    tokens_json = json.dumps({h: n for n, _, h in issued}, indent=1)
    port = a.ssh_target.partition(":")[2] or "22"
    script = (SHARE_INSTALL_SH.replace("__SSHPORT__", port).replace("__HOSTS__", " ".join(share_hosts(ip)))
              .replace("__AUTHPY__", SHARE_AUTH_PY.rstrip("\n")).replace("__AUTHUNIT__", SHARE_AUTH_UNIT.rstrip("\n"))
              .replace("__NGINX__", SHARE_NGINX.rstrip("\n")).replace("__TOKENS__", tokens_json))
    say("• Настраиваю защищённый доступ: HTTPS, ключи, файрвол, fail2ban (2–5 минут) …")
    prefix, pw = remote_root_prefix(a)
    r = ssh(a, f"{prefix}bash -s", check=False, timeout=1800, stdin=((pw + "\n") if pw else "") + script)
    del pw, script
    out = (r.stdout or "") + (r.stderr or "")
    m = re.search(r"GK_HOST=([A-Za-z0-9.-]+)", out)
    if r.returncode != 0 or not m:
        reason = re.search(r"GK_FAIL (.+)", out)
        steps = re.findall(r"GK_STEP (\S+)", out)
        warn.append("Доступ для других НЕ открыт: " + (reason.group(1) if reason else
                    f"ошибка на шаге «{steps[-1] if steps else '?'}»: {out.strip()[-300:]}"))
        return {}
    host = m.group(1)
    url = f"https://{host}"
    # verify from outside: no key -> 401, forbidden path -> 404, a real key -> 200
    def probe(path, tok=None):
        req = urllib.request.Request(url + path, headers={"Authorization": f"Bearer {tok}"} if tok else {})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except Exception:
            return None
    checks = {"без ключа": probe("/v1/models"), "с ключом": probe("/v1/models", issued[0][1]),
              "запрещённый /api/pull": probe("/api/pull", issued[0][1])}
    good = checks == {"без ключа": 401, "с ключом": 200, "запрещённый /api/pull": 404}
    (log if good else warn).append("проверка доступа снаружи: " + ", ".join(f"{k} → {v}" for k, v in checks.items())
                                   + (" ✅" if good else " ❗ ожидалось 401 / 200 / 404"))
    SHARE_DIR.mkdir(parents=True, exist_ok=True)
    share_state_path(host).write_text(json.dumps({"ssh_target": a.ssh_target, "url": url, "model": model,
                                                  "users": {n: h for n, _, h in issued}}, indent=1), encoding="utf-8")
    log.append(f"доступ открыт для: {', '.join(names)} (ключи показаны в отдельном окне)")
    say("• Ключи для людей — в открывшемся окне (показываются один раз) …")
    share_show_window(url, model, issued)
    del issued
    me = Path(sys.argv[0]).resolve()
    return {"Общий доступ": f"{url}/v1  (OpenAI-совместимый, только с ключом)",
            "Выдать ключ ещё одному": f'python -I "{me}" --share-add <имя> --share-host {host}',
            "Отозвать ключ": f'python -I "{me}" --share-revoke <имя> --share-host {host}',
            "Кто имеет доступ": f'python -I "{me}" --share-list --share-host {host}'}


def share_cli(argv):
    p = argparse.ArgumentParser(prog="setup.py --share-…")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--share-add"); g.add_argument("--share-revoke"); g.add_argument("--share-list", action="store_true")
    p.add_argument("--share-host", required=True)
    o = p.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9.-]{4,253}", o.share_host):
        fail("неверный --share-host")
    path = share_state_path(o.share_host)
    if not path.exists():
        fail(f"нет данных о доступе для {o.share_host} (ищу в {SHARE_DIR})")
    st = json.loads(path.read_text(encoding="utf-8"))
    a = argparse.Namespace(ssh_target=st["ssh_target"])
    if o.share_list:
        say(f"{st['url']} — доступ у: {', '.join(st['users']) or 'никого'}")
        return
    name = (o.share_add or o.share_revoke).lower()
    if not SHARE_NAME_RE.match(name):
        fail("имя: латиница в нижнем регистре, цифры, _ и -, до 32 символов")
    if o.share_revoke:
        if st["users"].pop(name, None) is None:
            fail(f"у {name} нет ключа")
        share_push_tokens(a, st["users"])
        say(f"✔ Ключ {name} отозван. Доступ закрыт сразу.")
    else:
        if name in st["users"]:
            fail(f"у {name} уже есть ключ — сначала отзовите его (--share-revoke {name})")
        issued = share_new_tokens([name])
        st["users"][name] = issued[0][2]
        share_push_tokens(a, st["users"])
        say(f"✔ Ключ для {name} создан — он в открывшемся окне.")
        share_show_window(st["url"], st["model"], issued)
    path.write_text(json.dumps(st, indent=1), encoding="utf-8")


WATCHDOG_SH = r'''#!/bin/bash
# goose-setup-kit idle watchdog: deletes this Paperspace machine after IDLE minutes without model requests.
set -u
CONF="${GOOSE_WD_CONF:-/etc/goose-watchdog}"
IDLE_MIN=$(cat "$CONF/idle_minutes")
MID=$(cat "$CONF/machine_id")
UP=$(cut -d. -f1 /proc/uptime)
[ "$UP" -lt $((IDLE_MIN * 60)) ] && exit 0        # just booted: give it a full idle window first
REQ='POST +"/(api/(chat|generate|embed|embeddings)|v1/(chat/completions|completions|embeddings))'
if journalctl -u ollama --since "-${IDLE_MIN}min" --no-pager -o cat 2>/dev/null | grep -qE "$REQ"; then
  exit 0
fi
logger -t goose-watchdog "no requests for ${IDLE_MIN} min: deleting machine $MID"
CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 -X DELETE -H @"$CONF/auth_header" \
  "https://api.paperspace.com/v1/machines/$MID")
case "$CODE" in
  2*) logger -t goose-watchdog "delete accepted (HTTP $CODE)" ;;
  *)  logger -t goose-watchdog "delete failed (HTTP $CODE): powering off to stop GPU billing"; systemctl poweroff ;;
esac
'''

WATCHDOG_UNITS = '''[Unit]
Description=goose-setup-kit: delete this machine when the model is idle

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/goose-idle-watchdog
===TIMER===
[Unit]
Description=goose-setup-kit: idle check every 5 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
'''


def install_idle_watchdog(a, mid, idle_hours):
    """Root-only watchdog on the machine. The Paperspace key travels in the SSH stdin, never in argv."""
    key = cred_read(PS_CRED)
    if not re.fullmatch(r"[A-Za-z0-9._-]{16,200}", key or "") or not re.fullmatch(r"[A-Za-z0-9]{4,40}", mid):
        fail("нет ключа Paperspace или неверный id машины — сторож не установлен")
    service, timer = WATCHDOG_UNITS.split("===TIMER===\n")
    installer = "\n".join([
        "set -e; umask 077",
        "install -d -m 700 /etc/goose-watchdog",
        f"echo '{int(float(idle_hours) * 60)}' > /etc/goose-watchdog/idle_minutes",
        f"echo '{mid}' > /etc/goose-watchdog/machine_id",
        "cat > /etc/goose-watchdog/auth_header <<'GWKEY'", f"Authorization: Bearer {key}", "GWKEY",
        "chmod 600 /etc/goose-watchdog/*",
        "cat > /usr/local/sbin/goose-idle-watchdog <<'GWSH'", WATCHDOG_SH.rstrip("\n"), "GWSH",
        "chmod 700 /usr/local/sbin/goose-idle-watchdog",
        "umask 022",
        "cat > /etc/systemd/system/goose-watchdog.service <<'GWUNIT'", service.rstrip("\n"), "GWUNIT",
        "cat > /etc/systemd/system/goose-watchdog.timer <<'GWUNIT'", timer.rstrip("\n"), "GWUNIT",
        "systemctl daemon-reload && systemctl enable --now goose-watchdog.timer >/dev/null 2>&1",
        "systemctl is-active goose-watchdog.timer", ""])
    prefix, pw = remote_root_prefix(a)
    r = ssh(a, f"{prefix}bash -s", check=False, timeout=120,
            stdin=((pw + "\n") if pw else "") + installer)
    del key, installer, pw
    if r.returncode != 0 or "active" not in r.stdout:
        warn.append("Сторож простоя НЕ установлен — машину придётся удалить вручную. " + (r.stderr or "").strip()[-300:])
        return False
    log.append(f"сторож: машина удалит себя после {idle_hours} ч без запросов к модели")
    return True


def ps_action(action, mid):
    if not re.fullmatch(r"[A-Za-z0-9]{4,40}", mid):
        fail("неверный id машины")
    if action == "stop":
        ps_api("PATCH", f"/machines/{mid}/stop")
        say(f"✔ Машина {mid} выключается. Оплата GPU остановится, диск продолжает оплачиваться.")
    else:
        ps_api("DELETE", f"/machines/{mid}")
        say(f"✔ Машина {mid} удаляется вместе с диском.")


# ---------- Goose ----------
def need_yaml():
    try:
        import yaml
    except ImportError:
        say("• Устанавливаю модуль PyYAML для Python (один раз) …")
        run([sys.executable, "-m", "pip", "install", "--user", "--quiet", "pyyaml"], timeout=300, quiet=True)
        import site, importlib
        sys.path.append(site.getusersitepackages())       # -I skips the user site; add it explicitly
        importlib.invalidate_caches()
        import yaml
    return yaml


def goose_cfg_load():
    yaml = need_yaml()
    if not GOOSE_CFG.exists():
        fail(f"не найден конфиг Goose: {GOOSE_CFG}. Запустите Goose Desktop хотя бы раз.")
    return yaml, (yaml.safe_load(GOOSE_CFG.read_text(encoding="utf-8")) or {})


def goose_cfg_save(yaml, cfg):
    GOOSE_CFG.write_text(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True), encoding="utf-8")


def connect_goose(provider, model, extra):
    yaml, cfg = goose_cfg_load()
    backup(GOOSE_CFG)
    prov = cfg.get("providers") or {}
    entry = prov.get(provider) or {}
    entry.update({"enabled": True, "model": model, "configured": True})
    prov[provider] = entry
    cfg["providers"], cfg["active_provider"] = prov, provider
    cfg.update(extra)
    goose_cfg_save(yaml, cfg)
    log.append(f"Goose: активный провайдер {provider}, модель {model}")


def verify_goose(provider, model):
    if not shutil.which("goose"):
        return
    say("• Проверяю подключение коротким запросом …")
    r = run(["goose", "run", "--no-session", "-q", "--max-turns", "1", "--provider", provider, "--model", model,
             "-t", "Reply with the single word OK."], timeout=300, check=False, quiet=True)
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode == 0 and "ok" in out.lower():
        log.append("проверочный запрос через Goose прошёл ✅")
    else:
        warn.append("проверочный запрос не прошёл: " + re.sub(r"sk-ant-\S+", "sk-ant-***", out.strip())[-400:])


def install_usage_tools():
    dst = HOME / "goose-effort/server.js"
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(KIT / "extension/server.js", dst)
    yaml, cfg = goose_cfg_load()
    ext = cfg.get("extensions") or {}
    if "efforttokens" not in ext:
        backup(GOOSE_CFG)
        ext["efforttokens"] = {"enabled": True, "type": "stdio", "name": "Effort & Tokens",
                               "description": "Уровень рассуждения Claude и расход токенов",
                               "cmd": "node", "args": [str(dst)], "envs": {}, "env_keys": [],
                               "timeout": 60, "cwd": None, "bundled": None}
        cfg["extensions"] = ext
        goose_cfg_save(yaml, cfg)
    log.append("расширение Goose «Effort & Tokens» подключено")
    pdst = HOME / ".claude/local-plugins/usage-line"
    shutil.copytree(KIT / "plugin/usage-line", pdst, dirs_exist_ok=True)
    run(["claude", "plugin", "marketplace", "add", str(pdst)], timeout=120, check=False, quiet=True)
    r = run(["claude", "plugin", "install", "usage-line@local-usage-line", "--scope", "user"],
            timeout=120, check=False, quiet=True)
    log.append("плагин строки «5ч %» установлен" if r.returncode == 0 or "already" in (r.stdout + r.stderr)
               else "плагин строки «5ч %»: не удалось установить, см. `claude plugin list`")


def main():
    if len(sys.argv) == 3 and sys.argv[1] in ("--paperspace-stop", "--paperspace-delete"):
        return ps_action(sys.argv[1].rsplit("-", 1)[1], sys.argv[2])
    if len(sys.argv) > 1 and sys.argv[1] in ("--share-add", "--share-revoke", "--share-list", "--share-host"):
        return share_cli(sys.argv[1:])
    p = argparse.ArgumentParser(description="Goose setup kit  (also: --paperspace-stop ID | --paperspace-delete ID)")
    p.add_argument("--model", required=True, choices=CLAUDE_MODELS + OPEN_MODELS + ["huggingface"])
    p.add_argument("--hf-link", default="-")
    p.add_argument("--access", default="subscription", choices=["subscription", "api-key"])
    p.add_argument("--server", default="local", choices=["local", "remote", "paperspace"])
    p.add_argument("--ssh-target", default="-")
    p.add_argument("--region", default="ny2", choices=["ny2", "ca1", "ams1"])
    p.add_argument("--auto-shutdown", default="8", choices=["1", "8", "24", "168"])
    p.add_argument("--machine-type", default="auto")
    p.add_argument("--idle-delete", default="2", choices=["1", "2", "4", "8", "off"])
    p.add_argument("--share", default="off", choices=["on", "off"])
    p.add_argument("--share-users", default="friend")
    p.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--connect", default="no", choices=["yes", "no"])
    p.add_argument("--usage-tools", default="no", choices=["yes", "no"])
    a = p.parse_args()
    a.ssh_target = "" if a.ssh_target == "-" else a.ssh_target
    if a.ssh_target and not SSH_RE.match(a.ssh_target):
        fail("ssh_target должен быть вида user@host или user@host:порт")
    share_names = list(dict.fromkeys(n.strip().lower() for n in a.share_users.split(",") if n.strip()))
    if a.share == "on" and (not share_names or len(share_names) > 20 or not all(SHARE_NAME_RE.match(n) for n in share_names)):
        fail("share_users: имена через запятую (латиница, цифры, _ и -), до 20 человек")
    if not re.fullmatch(r"auto|[A-Za-z0-9.+-]{2,30}", a.machine_type):
        fail("machine_type: auto или метка типа машины Paperspace, например A4000")

    say("=== Установка ===")
    if a.model in CLAUDE_MODELS:
        if a.server != "local":
            warn.append("Claude работает в облаке Anthropic, сервер для него не нужен — пропущено.")
        provider, gmodel, conn, extra = setup_claude(a)
    else:
        model, size_gb = resolve_open_model(a)
        if a.server == "paperspace":
            provider, gmodel, conn, extra = setup_paperspace(a, model, size_gb)
        elif a.server == "remote":
            provider, gmodel, conn, extra = setup_ollama_remote(a, model)
        else:
            provider, gmodel, conn, extra = setup_ollama_local(a, model)

    if a.share == "on":
        if provider == "ollama" and a.server in ("remote", "paperspace"):
            conn.update(setup_share(a, gmodel, share_names))
        else:
            warn.append("Общий доступ работает только для открытых моделей на сервере (remote / paperspace) — пропущено.")

    if a.connect == "yes":
        connect_goose(provider, gmodel, extra)
        if provider != "claude-acp":
            verify_goose(provider, gmodel)
    if a.usage_tools == "yes":
        if provider == "claude-acp":
            install_usage_tools()
        else:
            warn.append("Инструменты «effort / 5ч %» работают только с Claude по подписке — пропущено.")

    say("\n=== ДАННЫЕ ДЛЯ ПОДКЛЮЧЕНИЯ ===")
    for k, v in conn.items():
        say(f"{k}: {v}")
    say("\n=== СДЕЛАНО ===")
    for line in log:
        say(f"✔ {line}")
    for w in warn:
        say(f"⚠ {w}")
    say("\n=== ДАЛЬШЕ ===")
    if a.connect == "yes":
        say("Полностью закройте и заново откройте Goose Desktop, затем начните новый чат.")
    else:
        say("Агент к Goose не подключался. Подключить вручную: Goose → Settings → Models → "
            "провайдер и модель из блока «Данные для подключения».")


if __name__ == "__main__":
    main()
