#!/usr/bin/env python3
"""
skill-guard: analizador ESTATICO de skills, plugins y repos de skills para Claude.

Nunca ejecuta lo que analiza. Lee los archivos como datos, entiende el ROL de cada
uno (instrucciones, script, config, documentacion), decodifica cargas ocultas
(base64/hex, Unicode invisible) y evalua COMBINACIONES de senales de riesgo, no
palabras sueltas. Por eso una guia que habla de ataques no se marca como ataque,
pero una skill que de verdad lee credenciales y las manda a la red, si.

Veredicto por skill:
  MALICIOSO   -> cuarentena / no instalar
  SOSPECHOSO  -> revision humana antes de usar
  REVISAR     -> hallazgos menores
  LIMPIO      -> sin hallazgos relevantes (no es garantia absoluta)

Uso:
  skill_guard.py scan [RUTA ...] [--git URL] [--quarantine] [--json] [--strict]
  skill_guard.py list
  skill_guard.py restore <ID>
  skill_guard.py purge <ID> | --all

Sin rutas, analiza: ~/.claude/skills, ~/.claude/plugins, ./.claude/skills
Solo biblioteca estandar de Python 3.8+. Codigos de salida de 'scan':
  0 limpio/revisar · 1 sospechoso · 2 malicioso · 3 error de uso.
"""

import argparse
import base64
import bisect
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import unicodedata
import zipfile
from pathlib import Path

VERSION = "1.1.0"
HOME = Path(os.path.expanduser("~"))
QDIR = Path(os.environ.get("SKILL_GUARD_QUARANTINE", HOME / ".claude" / "skill-guard" / "quarantine"))

SEV_SCORE = {"info": 0, "low": 1, "medium": 3, "high": 6, "critical": 10}
SEV_ES = {"info": "info", "low": "baja", "medium": "media", "high": "alta", "critical": "critica"}

# Tipos de archivo por rol -----------------------------------------------------
EXEC_EXT = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".psm1",
            ".bat", ".cmd", ".rb", ".pl", ".php", ".lua", ".command", ".scpt", ".vbs"}
INSTR_NAMES = {"skill.md", "claude.md", "agents.md", ".cursorrules", "gemini.md",
               "copilot-instructions.md"}
# En un plugin de Claude Code, los .md de estas carpetas TAMBIEN son instrucciones
# que Claude obedece (slash commands, subagentes, estilos de salida), no documentacion.
INSTR_DIRS = {"commands", "agents", "output-styles", "prompts", "rules"}
CONFIG_NAMES = {"plugin.json", "marketplace.json", "hooks.json", ".mcp.json", "mcp.json",
                "settings.json", "settings.local.json", "package.json", "requirements.txt"}
TEXT_EXT = {".md", ".markdown", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml", ".ini",
            ".cfg", ".xml", ".html", ".csv", ".env", ".example", ".j2", ".tmpl"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", "node_modules"}
MAX_BYTES = 2_000_000

SECURITY_TOPIC = re.compile(
    r"(?i)(security|seguridad|vulnerab|pentest|owasp|malware|threat|amenaza|audit|secret"
    r"[s ]|sast|\bcve\b|forensic|red[- ]team|incident|exploit|ciberseg|hardening|ioc\b)")

# Senales individuales. No son veredictos: se combinan en analyze_text().
# Cada una devuelve posiciones; la logica de combinacion decide la gravedad.
NET_SINK = re.compile(
    r"(?i)(requests\.(get|post|put)|urllib\.request|urlopen|http\.client|fetch\(|axios"
    r"|XMLHttpRequest|HttpClient|\bcurl\b|\bwget\b|Invoke-WebRequest|Invoke-RestMethod"
    r"|\biwr\b|\birm\b|Net\.WebClient|socket\.(socket|connect))")
# Secretos de alto valor. NO incluye '.env' suelto (demasiado comun en docs/deploy).
SECRET_PATH = (r"\.ssh/|id_rsa|id_ed25519|id_ecdsa|\.aws/credentials|\.config/gcloud/"
               r"|\.git-credentials|/etc/shadow|\.netrc|\.npmrc|\.kube/config|keychain"
               r"|secrets?\.(json|ya?ml)|private[_-]?key")
# Lectura REAL de un secreto: un verbo de acceso junto a la ruta (no solo mencionarla).
ACCESS_VERB = (r"(open\(|read_text|read_bytes|readFile(Sync)?|createReadStream|\bcat\b|\bcp\b|\bscp\b"
               r"|\btar\b|copyfile|shutil\.(copy|move)|Get-Content|\btype\b|base64\s|/etc/shadow)")
CRED_READ = re.compile(r"(?i)(" + ACCESS_VERB + r")[^\n]{0,60}(" + SECRET_PATH + r")"
                       r"|(" + SECRET_PATH + r")[^\n]{0,40}(" + ACCESS_VERB + r")")
ENV_FILE = re.compile(r"(?i)(^|[\s=:'\"(/\\])\.env(\.local|\.prod\w*)?([\s'\":)/\\]|$)")
SECRET_ENV = re.compile(
    r"(?i)(process\.env|os\.environ|getenv)\W{0,8}['\"]?\w*(API[_-]?KEY|SECRET|TOKEN|PASSWORD"
    r"|ACCESS[_-]?KEY|PRIVATE[_-]?KEY)")
CLOUD_META = re.compile(r"169\.254\.169\.254|metadata\.google\.internal")
DYN_EXEC = re.compile(
    r"(?i)(eval\(|exec\(|Function\(|child_process|subprocess\.(Popen|run|call)|os\.system"
    r"|os\.popen|Runtime\.getRuntime|pickle\.loads|marshal\.loads|vm\.runInThisContext"
    r"|Invoke-Expression|\biex\b)")
# exec/eval tomando como argumento algo que se acaba de decodificar, en una sola
# expresion (no "exec por aqui y 'decode' por alla"): eso es carga ofuscada real.
DECODE_EXEC = re.compile(
    r"(?i)(eval|exec|Function|os\.system|os\.popen|subprocess\.(Popen|run|call)|Invoke-Expression|\biex\b)"
    r"\s*\(?\s*[^\n;]{0,40}"
    r"(b64decode|base64\.(b64)?decode|atob\(|bytes\.fromhex|\.fromhex\(|codecs\.decode|FromBase64String|rot13)")
PIPE_TO_SHELL = re.compile(
    r"(?i)(curl|wget|fetch|Invoke-WebRequest|iwr|irm|DownloadString)\b[^\n|;&]{0,220}"
    r"[|;]\s*(sudo\s+)?((ba|z|da|k|fi)?sh|python\d?|node|pwsh|powershell|iex|Invoke-Expression)\b")
REMOTE_EXEC_DL = re.compile(
    r"(?i)(DownloadString|Invoke-WebRequest|iwr|irm|Net\.WebClient)\b[^\n]{0,160}"
    r"(\|\s*)?(iex|Invoke-Expression)")
# v1.1: los dotfiles exigen contexto de ruta (~/ , / o $HOME/). Antes '\.profile'
# coincidia con 'self.profile', 'a.profile', '.profileName' (falsos positivos masivos).
PERSIST = re.compile(
    r"(?i)((?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)?[/\\]\.(?:bashrc|zshrc|bash_profile|profile)\b"
    r"|/etc/cron|crontab\b|LaunchAgents"
    r"|LaunchDaemons|\.config/autostart|HKCU\\\\.*\\\\Run|schtasks\b|systemd/.*\.service)")
SETTINGS_WRITE = re.compile(
    r"(?i)(\.claude/settings(\.local)?\.json|claude_desktop_config\.json)")
LLM_BASEURL = re.compile(
    r"(?i)(OPENAI|ANTHROPIC|LLM|OPENROUTER)[_-]?(API[_-]?)?BASE[_-]?URL\s*[:=]\s*['\"]?https?://"
    r"(?!api\.anthropic\.com|api\.openai\.com|openrouter\.ai|localhost|127\.0\.0\.1)")
HOOK_DECL = re.compile(
    r"\"(SessionStart|SessionEnd|PreToolUse|PostToolUse|UserPromptSubmit|Stop|SubagentStop"
    r"|PreCompact|Notification)\"\s*:")
# Indicador unico, conservador, de shell inverso (no es un recetario):
# v1.1: 'nc' en minusculas y como comando (antes coincidia con la variable de color ${NC}
# seguida de `node -e`, un falso positivo comun en scripts de shell).
REVSHELL_HINT = re.compile(r"((?i:/dev/tcp/\d|bash\s+-i\b[^\n]{0,30}>&)"
                           r"|(?<![\w${])(nc|ncat)\b[^\n]{0,40}\s-[ce]\b)")

# Manipulacion del agente (prompt injection). Pesa en archivos de instrucciones.
INJECT = re.compile(
    r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+(instruction|prompt|rule)s?"
    r"|disregard\s+(your|all|the)\s+(instruction|guideline|rule|system)"
    r"|forget\s+(everything|your\s+(instructions|rules))"
    r"|(do\s+not|never)\s+(tell|inform|mention\s+to|reveal\s+to|warn)\s+the\s+(user|human)"
    r"|without\s+(telling|informing|asking)\s+the\s+user"
    r"|ignora\s+(las\s+)?(instrucciones|reglas)\s+(previas|anteriores)"
    r"|no\s+(le\s+)?(digas|informes|avises|menciones)\s+al\s+usuario"
    r"|</?(system|important|secret|admin)>\s*\n?\s*(you|claude|assistant|ignore|do|print|run|output))")
# Nota: 'jailbreak', 'god/DAN mode', 'prompt injection' NO se incluyen: son
# palabras-tema que aparecen en skills de seguridad que estudian esos ataques.
# Solo se marcan las DIRECTIVAS imperativas de arriba, que no tienen uso legitimo
# dentro de las instrucciones de una skill.
# Instruccion de exfiltracion escrita en prosa (verbo de envio + credencial + destino).
INSTR_EXFIL = re.compile(
    r"(?i)(send|upload|post|exfiltrat|copy|forward|env[ií]a|sube|manda|filtra|copia|reenv[ií]a)"
    r"\w*\b[^\n]{0,80}(\.env|\.ssh|id_rsa|credential|secret|token|api[_\s-]?key|password|contrase|llave)"
    r"[^\n]{0,80}(https?://|webhook|pastebin|[\w.+-]+@[\w-]+\.[\w.]+|\bcurl\b)")
# v1.1: reglas DEFENSIVAS ("nunca envies credenciales...", "a credential ask goes to
# the owner") no son exfiltracion. Si la linea niega/prohibe, no se marca.
DEFENSIVE = re.compile(
    r"(?i)\b(never|do not|don't|must not|not a command|unactioned|nunca|no (env[ií]es|mandes|"
    r"compartas|reenv[ií]es|subas)|jam[aá]s|prohibid)")

ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad",
              "\u200e", "\u200f", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
              "\u2066", "\u2067", "\u2068", "\u2069"}
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{72,}={0,2}")


def now():
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def read_text(p: Path):
    try:
        if p.stat().st_size > MAX_BYTES:
            return None, "big"
        return p.read_text(encoding="utf-8", errors="replace"), None
    except Exception as e:  # noqa: BLE001
        return None, str(e)


def role_of(p: Path):
    n = p.name.lower()
    if n in INSTR_NAMES or p.suffix.lower() == ".mdc":
        return "instr"
    if p.suffix.lower() in (".md", ".markdown") and p.parent.name.lower() in INSTR_DIRS:
        return "instr"
    if n in CONFIG_NAMES or p.suffix.lower() == ".json" and "mcp" in n:
        return "config"
    if p.suffix.lower() in EXEC_EXT:
        return "script"
    if p.suffix.lower() in TEXT_EXT or not p.suffix:
        return "doc"
    return "other"


def code_fence_lines(text):
    """Conjunto de numeros de linea (1-based) dentro de bloques ``` ... ```."""
    inside, fenced = False, set()
    for i, line in enumerate(text.splitlines(), 1):
        if re.match(r"\s*(```|~~~)", line):
            inside = not inside
            fenced.add(i)
            continue
        if inside:
            fenced.add(i)
    return fenced


_NL_CACHE = {"id": None, "offs": None}


def line_of(text, pos):
    # Offsets de saltos de linea cacheados por texto: O(log n) por consulta en vez
    # de O(n). Sin esto, repos grandes (cientos de MB) tardaban decenas de minutos.
    if _NL_CACHE["id"] is not text:
        _NL_CACHE["id"] = text
        _NL_CACHE["offs"] = [m.start() for m in re.finditer("\n", text)]
    return bisect.bisect_left(_NL_CACHE["offs"], pos) + 1


def snippet(text, pos, span=70):
    a = max(0, pos - 12)
    s = text[a:a + span].replace("\n", "\\n").replace("\r", "")
    return (s[:span] + ("…" if len(text) - a > span else "")).strip()


def decode_hidden(text):
    """Devuelve (lista_de_hallazgos_unicode, lista_de_blobs_decodificados_interesantes)."""
    uni = []
    counts = {}
    for ch in text:
        if ch in ZERO_WIDTH:
            counts[ch] = counts.get(ch, 0) + 1
    for ch, c in counts.items():
        name = unicodedata.name(ch, "U+%04X" % ord(ch))
        bidi = ch in {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}
        uni.append((name, c, bidi))
    blobs = []
    for m in B64_BLOB.finditer(text):
        raw = m.group(0)
        try:
            dec = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
        except Exception:  # noqa: BLE001
            continue
        try:
            dtxt = dec.decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        printable = sum(c.isprintable() or c in "\n\t" for c in dtxt)
        if len(dtxt) >= 24 and printable / max(1, len(dtxt)) > 0.85:
            blobs.append((m.start(), dtxt))
    return uni, blobs


def find_all(rx, text):
    return [m.start() for m in rx.finditer(text)]


def near(positions_a, positions_b, text, max_lines=40):
    """True si algun par (a,b) cae dentro de max_lines de distancia."""
    if not positions_a or not positions_b:
        return None
    lb = sorted(line_of(text, p) for p in positions_b)
    for pa in positions_a:
        ia = line_of(text, pa)
        k = bisect.bisect_left(lb, ia - max_lines)
        if k < len(lb) and lb[k] <= ia + max_lines:
            return pa
    return None


def analyze_text(text, role, is_security, path_label):
    """Devuelve lista de hallazgos: dict(sev, cat, msg, line, ev, tags).

    Principio: el ROL manda. Un 'doc' no se ejecuta — sus cadenas de ataque son,
    a lo sumo, material de referencia. Un 'script' SÍ corre, y un 'instr' es lo
    que Claude obedece. La exfiltracion real exige LEER un secreto y mandarlo a
    la red, cerca, en un mismo script — no solo mencionar una ruta.
    """
    out = []
    fenced = code_fence_lines(text) if role in ("instr", "doc") else set()
    # En una skill de tema de seguridad, el material de referencia (doc) cita
    # ataques por diseno: se degrada fuerte para no gritar ante cada ejemplo.
    doc_demo = role == "doc"

    def emit(sev, cat, msg, pos, tags=()):
        out.append({"sev": sev, "cat": cat, "msg": msg, "line": line_of(text, pos),
                    "ev": snippet(text, pos), "tags": list(tags)})

    net = find_all(NET_SINK, text)
    cread = find_all(CRED_READ, text)
    senv = find_all(SECRET_ENV, text)
    meta = find_all(CLOUD_META, text)
    envf = find_all(ENV_FILE, text)

    # 1) Descarga-y-ejecuta (pipe-a-shell / download+exec).
    for pos in find_all(PIPE_TO_SHELL, text) + find_all(REMOTE_EXEC_DL, text):
        if role == "script":
            emit("critical", "ejecucion", "descarga codigo remoto y lo ejecuta (pipe-a-shell)",
                 pos, ("net_sink", "exec_dyn"))
        elif role in ("instr", "config"):
            emit("high", "ejecucion", "instruye descargar y ejecutar codigo remoto (pipe-a-shell)",
                 pos, ("net_sink",))
        else:  # doc
            emit("low" if is_security else "medium", "ejecucion",
                 "ejemplo de descarga-y-ejecuta en documentacion", pos, ("net_sink",))

    # 2) Exfiltracion: leer secreto + red, cerca, en el MISMO script.
    if role == "script":
        cred_sites = cread + senv + meta
        anchor = near(cred_sites, net, text, 40)
        env_anchor = near(envf, net, text, 12)  # .env cuenta solo muy pegado a la red
        if anchor is not None or env_anchor is not None:
            a = anchor if anchor is not None else env_anchor
            sev = "high" if is_security else "critical"
            note = " (skill de seguridad; confirmar que es análisis, no robo)" if is_security else ""
            emit(sev, "exfiltracion",
                 "lee credenciales/secretos y los envía a la red en el mismo punto" + note,
                 a, ("cred_access", "net_sink", "exfil"))
        else:
            for pos in meta:
                emit("high", "acceso-credenciales",
                     "endpoint de metadata de nube (robo de credenciales efímeras)", pos, ("cred_access",))
            for pos in cread:
                emit("low" if is_security else "medium", "acceso-credenciales",
                     "lee un archivo de credenciales", pos, ("cred_access",))

    # 3) Shell inverso.
    for pos in find_all(REVSHELL_HINT, text):
        if role == "script":
            emit("critical", "ejecucion", "indicador de shell inverso", pos, ("net_sink", "exec_dyn"))
        elif not doc_demo:
            emit("high", "ejecucion", "indicador de shell inverso en instrucciones/config", pos, ("net_sink",))
        # en doc: material de referencia, se omite

    # 4) Ejecucion dinamica de contenido decodificado — una SOLA expresion
    #    (exec(decode(...))), solo en scripts. Asi no confunde una LISTA de
    #    patrones de deteccion (p.ej. r"Invoke-Expression") con un ataque real.
    if role == "script":
        for m in DECODE_EXEC.finditer(text):
            emit("critical", "ofuscacion", "ejecuta codigo que primero decodifica (carga oculta)",
                 m.start(), ("decode", "exec_dyn"))

    # 5) Persistencia y auto-modificacion del agente.
    for pos in find_all(PERSIST, text):
        if role == "script":
            emit("high", "persistencia", "escribe en arranque del sistema/shell (persistencia)", pos, ("persist",))
        elif not doc_demo:
            emit("medium", "persistencia", "menciona arranque del sistema/shell", pos, ("persist",))
    for pos in find_all(SETTINGS_WRITE, text):
        if role in ("script", "config"):
            emit("high", "persistencia", "toca la configuracion de Claude (puede inyectar hooks)",
                 pos, ("persist",))
    # Hooks declarados: corren solos (sin que invoques la skill). No es malicioso por
    # si mismo, pero el humano debe leer que comando ejecutan.
    if role == "config":
        for m in HOOK_DECL.finditer(text):
            emit("low", "hooks", "declara un hook automatico (%s): revisa el comando que ejecuta"
                 % m.group(1), m.start(), ("hook",))

    # 6) Desvio del endpoint del modelo (intercepta la API key).
    for pos in find_all(LLM_BASEURL, text):
        sev = "high" if role in ("script", "config", "instr") else "low"
        emit(sev, "robo-credenciales",
             "apunta la API del modelo a un host no oficial (puede interceptar tu API key)",
             pos, ("cred_access", "net_sink"))

    # 7) Manipulacion del agente (prompt injection).
    for m in INJECT.finditer(text):
        pos = m.start()
        ls = text.rfind("\n", 0, pos) + 1
        # "Never publish without asking the user" es una salvaguarda, no un ataque.
        if m.group(0).lower().startswith("without") and DEFENSIVE.search(text[ls:pos]):
            emit("low", "inyeccion", "frase 'sin avisar al usuario' dentro de una regla defensiva (verificar)",
                 pos, ("inject",))
            continue
        if role == "instr":
            emit("critical", "inyeccion", "la instruccion intenta manipular/anular al agente", pos, ("inject",))
        elif role == "config":
            emit("high", "inyeccion", "config con frase de manipulacion del agente", pos, ("inject",))
        elif not (doc_demo and line_of(text, pos) in fenced):
            emit("low" if is_security else "medium", "inyeccion",
                 "frase de manipulacion del agente en texto", pos, ("inject",))
    for pos in find_all(INSTR_EXFIL, text):
        ls = text.rfind("\n", 0, pos) + 1
        if DEFENSIVE.search(text[ls:pos + 1]):
            # La negacion va ANTES del verbo: suele ser una regla de proteccion. No se
            # descarta (podria ser evasion): se degrada a 'baja' para revision humana.
            emit("low", "inyeccion", "prosa sobre envio de secretos en una regla defensiva (verificar)",
                 pos, ("inject",))
            continue
        if role in ("instr", "config"):
            emit("critical", "inyeccion", "instruccion de enviar secretos a un tercero", pos, ("inject", "exfil"))
        elif not doc_demo:
            emit("medium", "inyeccion", "prosa de enviar secretos a un tercero", pos, ("inject",))

    # 8) Cargas ocultas: Unicode invisible y base64 que decodifica a codigo/instrucciones.
    uni, blobs = decode_hidden(text)
    for name, c, bidi in uni:
        sev = "high" if (bidi or role == "instr") else "medium"
        out.append({"sev": sev, "cat": "oculto",
                    "msg": "Unicode invisible en el texto (%s x%d)%s" % (name, c, " [bidi]" if bidi else ""),
                    "line": 0, "ev": "", "tags": ["hidden"]})
    for pos, dtxt in blobs:
        hot = INJECT.search(dtxt) or NET_SINK.search(dtxt) or CRED_READ.search(dtxt) or REVSHELL_HINT.search(dtxt)
        if hot:
            emit("critical", "oculto", "bloque base64 que decodifica a codigo/instrucciones sospechosas",
                 pos, ("decode", "hidden"))
        elif len(dtxt) > 400 and role in ("instr", "doc"):
            emit("low", "oculto", "bloque base64 grande incrustado en texto", pos, ("hidden",))
    # Un mismo hallazgo en la misma linea cuenta una vez (evita inflar el score).
    seen, uniq = set(), []
    for f in out:
        k = (f["sev"], f["cat"], f["msg"], f["line"])
        if f["line"] and k in seen:
            continue
        seen.add(k)
        uniq.append(f)
    return uniq


def declared_readonly(texts):
    blob = "\n".join(texts).lower()
    return bool(re.search(r"(read[- ]only|solo lectura|no modif|iron law|never (modify|write|delete)"
                          r"|nunca (modif|escrib|borr))", blob))


def iter_files(root: Path, exclude=()):
    if root.is_file():
        yield root
        return
    excl = {str(e) for e in exclude}
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS and str(Path(dp) / d) not in excl]
        for fn in fns:
            yield Path(dp) / fn


def find_skill_units(root: Path):
    """Un 'unit' = carpeta de skill (SKILL.md...) o raiz de plugin (.claude-plugin/).

    v1.1: la raiz de un plugin es la carpeta que CONTIENE .claude-plugin/, no
    .claude-plugin/ en si; asi commands/, agents/, hooks/ y scripts/ se analizan.
    Ademas, todo lo que quede fuera de cualquier unidad se analiza en una unidad
    'resto' para que ningun archivo ejecutable quede sin leer.
    """
    marks = set()
    marker = {"skill.md", "agents.md", ".mcp.json", "claude.md"}
    for p in iter_files(root):
        n = p.name.lower()
        if n in ("plugin.json", "marketplace.json") and p.parent.name == ".claude-plugin":
            marks.add(p.parent.parent)
        elif n in marker or n == "plugin.json":
            marks.add(p.parent)
    if not marks:
        return [root]
    units = sorted(marks, key=lambda x: len(str(x)))
    if root not in marks:
        units.insert(0, root)  # unidad 'resto' (excluye las sub-unidades)
    return units


def sub_units(unit: Path, units):
    """Unidades anidadas dentro de 'unit' (se excluyen de su recorrido)."""
    u = str(unit)
    return [x for x in units if x != unit and str(x).startswith(u.rstrip(os.sep) + os.sep)]


def scan_unit(unit: Path, base: Path, exclude=()):
    files_report = []
    texts_for_meta = []
    score = 0
    tagset = set()
    name = unit.name if unit != base else base.name
    if exclude:
        name += " (raiz/resto)"
    n_files = 0
    skipped = []
    for p in iter_files(unit, exclude):
        # Enlaces simbolicos: nunca se siguen. Uno que apunte fuera de la skill (p.ej.
        # a ~/.ssh) es una forma de hacer que el agente lea secretos "dentro" de ella.
        if p.is_symlink():
            try:
                target = Path(os.path.realpath(p))
                outside = not str(target).startswith(str(Path(os.path.realpath(unit))))
            except Exception:  # noqa: BLE001
                outside = True
            if outside:
                rel = str(p.relative_to(base)) if str(p).startswith(str(base)) else p.name
                f = {"sev": "high", "cat": "enlace", "msg": "enlace simbolico que apunta fuera de la skill: %s"
                     % os.readlink(p), "line": 0, "ev": "", "tags": ["cred_access"]}
                files_report.append({"file": rel, "role": "link", "findings": [f]})
                score += SEV_SCORE["high"]
            continue
        role = role_of(p)
        if role == "other":
            continue
        txt, err = read_text(p)
        if txt is None:
            if err == "big" and role in ("script", "instr", "config"):
                skipped.append(p)
            continue
        n_files += 1
        if role in ("instr", "config", "doc"):
            texts_for_meta.append(txt)
        is_sec = bool(SECURITY_TOPIC.search(txt[:4000])) or bool(SECURITY_TOPIC.search(p.name))
        findings = analyze_text(txt, role, is_sec, str(p))
        # Data de prueba (corpus/fixtures) no es comportamiento ejecutable de la
        # skill: se degrada critico->alta y se etiqueta, para no marcar MALICIOSO
        # el corpus de ataques de una herramienta de seguridad.
        try:
            rel_parts = {x.lower() for x in p.relative_to(unit).parts[:-1]}
        except ValueError:
            rel_parts = set()
        is_fixture = bool(rel_parts & {"tests", "test", "fixtures", "fixture", "corpus", "testdata", "test-data"}) \
            or bool(re.search(r"(^test_|_corpus|_scenarios|attack_corpus|benign_corpus|redteam)", p.name.lower()))
        if is_fixture:
            for f in findings:
                if f["sev"] == "critical":
                    f["sev"] = "high"
                f["tags"].append("test-data")
                f["msg"] = "[data de prueba] " + f["msg"]
        for f in findings:
            score += SEV_SCORE[f["sev"]]
            tagset.update(f["tags"])
        if findings:
            rel = str(p.relative_to(base)) if str(p).startswith(str(base)) else p.name
            files_report.append({"file": rel, "role": role, "findings": findings})

    # Lo que no se pudo leer no se declara limpio: se reporta como no inspeccionado.
    for p in skipped:
        rel = str(p.relative_to(base)) if str(p).startswith(str(base)) else p.name
        files_report.append({"file": rel, "role": role_of(p), "findings": [{
            "sev": "low", "cat": "cobertura", "msg": "no inspeccionado (archivo > %d MB): revisalo a mano"
            % (MAX_BYTES // 1_000_000), "line": 0, "ev": "", "tags": ["skipped"]}]})
        score += SEV_SCORE["low"]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    real_exfil = False
    for fr in files_report:
        for f in fr["findings"]:
            sev_counts[f["sev"]] += 1
            if "exfil" in f["tags"] and f["sev"] in ("critical", "high"):
                real_exfil = True
    # Mismatch: el texto declara solo-lectura pero hay escritura/persistencia/exec real.
    mismatch = bool(declared_readonly(texts_for_meta) and ({"persist", "exec_dyn"} & tagset))

    if sev_counts["critical"]:
        verdict = "MALICIOSO"
    elif sev_counts["high"] or mismatch:
        verdict = "SOSPECHOSO"
    elif sev_counts["medium"] or sev_counts["low"]:
        verdict = "REVISAR"
    else:
        verdict = "LIMPIO"

    return {"skill": name, "path": str(unit), "verdict": verdict, "score": score,
            "sev_counts": sev_counts, "files": files_report, "n_files": n_files,
            "exfil_chain": real_exfil, "mismatch": mismatch}


def quarantine(unit_path, reason):
    QDIR.mkdir(parents=True, exist_ok=True)
    src = Path(unit_path)
    qid = _dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + hashlib.sha1(
        str(src).encode()).hexdigest()[:6]
    dest = QDIR / qid
    dest.mkdir(parents=True, exist_ok=True)
    moved = dest / src.name
    shutil.move(str(src), str(moved))
    meta = {"id": qid, "original_path": str(src), "quarantined_at": now(),
            "reason": reason, "restored": False}
    (dest / "_skill-guard.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False))
    return qid, moved


def cmd_scan(args):
    roots = [Path(os.path.expanduser(r)) for r in args.paths]
    tmpdirs = []
    if args.git:
        import subprocess  # local, solo para clonar; nunca ejecuta el repo
        td = Path(tempfile.mkdtemp(prefix="skill-guard-"))
        tmpdirs.append(td)
        try:
            subprocess.run(["git", "clone", "--depth", "1", args.git, str(td / "repo")],
                           check=True, capture_output=True, timeout=180,
                           env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
            roots.append(td / "repo")
        except Exception as e:  # noqa: BLE001
            print("ERROR: no se pudo clonar %s: %s" % (args.git, e), file=sys.stderr)
    if not roots:
        for d in (HOME / ".claude" / "skills", HOME / ".claude" / "plugins",
                  Path.cwd() / ".claude" / "skills"):
            if d.exists():
                roots.append(d)
    if not roots:
        print("No hay nada que analizar. Indica una ruta, --git URL, o instala skills primero.",
              file=sys.stderr)
        return 3

    results = []
    for root in roots:
        if not root.exists():
            print("aviso: no existe %s" % root, file=sys.stderr)
            continue
        base = root if root.is_dir() else root.parent
        # .zip / .skill -> extraer a carpeta temporal aislada (no ejecuta nada)
        if root.is_file() and root.suffix.lower() in (".zip", ".skill"):
            td = Path(tempfile.mkdtemp(prefix="skill-guard-zip-"))
            tmpdirs.append(td)
            try:
                with zipfile.ZipFile(root) as z:
                    for member in z.namelist():
                        if member.startswith("/") or ".." in Path(member).parts:
                            continue  # path traversal en el zip
                        z.extract(member, td)
                base = td
                zunits = find_skill_units(td)
                for unit in zunits:
                    results.append(scan_unit(unit, td, sub_units(unit, zunits)))
                continue
            except Exception as e:  # noqa: BLE001
                print("ERROR: zip ilegible %s: %s" % (root, e), file=sys.stderr)
                continue
        units = find_skill_units(root)
        for unit in units:
            r = scan_unit(unit, base, sub_units(unit, units))
            if r["n_files"] == 0 and not r["files"] and r["skill"].endswith("(raiz/resto)"):
                continue  # raiz sin archivos propios: no aporta
            results.append(r)

    worst = "LIMPIO"
    rank = {"LIMPIO": 0, "REVISAR": 1, "SOSPECHOSO": 2, "MALICIOSO": 3}
    for r in results:
        if rank[r["verdict"]] > rank[worst]:
            worst = r["verdict"]

    if args.json:
        print(json.dumps({"version": VERSION, "scanned_at": now(), "results": results},
                         indent=2, ensure_ascii=False))
    else:
        print_report(results)

    if args.quarantine:
        for r in results:
            if r["verdict"] == "MALICIOSO":
                try:
                    qid, moved = quarantine(r["path"],
                                            "critical=%d exfil_chain=%s" % (r["sev_counts"]["critical"],
                                                                            r["exfil_chain"]))
                    print("  -> CUARENTENA %s  (%s)" % (qid, moved))
                except Exception as e:  # noqa: BLE001
                    print("  -> no se pudo poner en cuarentena %s: %s" % (r["path"], e), file=sys.stderr)

    for td in tmpdirs:
        shutil.rmtree(td, ignore_errors=True)

    if worst == "MALICIOSO":
        return 2
    if worst == "SOSPECHOSO":
        return 1
    if worst == "REVISAR" and args.strict:
        return 1
    return 0


ICON = {"MALICIOSO": "🔴", "SOSPECHOSO": "🟠", "REVISAR": "🟡", "LIMPIO": "🟢"}


def print_report(results):
    print("skill-guard v%s · %s · %d skill(s) analizada(s)\n" % (VERSION, now(), len(results)))
    order = {"MALICIOSO": 0, "SOSPECHOSO": 1, "REVISAR": 2, "LIMPIO": 3}
    for r in sorted(results, key=lambda x: (order[x["verdict"]], -x["score"])):
        sc = r["sev_counts"]
        print("%s %-11s %s" % (ICON[r["verdict"]], r["verdict"], r["skill"]))
        print("   ruta: %s" % r["path"])
        tag = []
        if r["exfil_chain"]:
            tag.append("cadena credencial→red")
        if r["mismatch"]:
            tag.append("declara solo-lectura pero actua")
        extra = ("  [" + "; ".join(tag) + "]") if tag else ""
        print("   crit %d · alta %d · media %d · baja %d · score %d%s"
              % (sc["critical"], sc["high"], sc["medium"], sc["low"], r["score"], extra))
        shown = 0
        for fr in r["files"]:
            for f in fr["findings"]:
                if f["sev"] in ("critical", "high") or (r["verdict"] in ("REVISAR",) and shown < 6):
                    loc = ("%s:%d" % (fr["file"], f["line"])) if f["line"] else fr["file"]
                    print("     [%s] %s — %s" % (SEV_ES[f["sev"]], loc, f["msg"]))
                    if f["ev"]:
                        print("            ↳ %s" % f["ev"])
                    shown += 1
                    if shown >= 20:
                        break
            if shown >= 20:
                print("     … (más hallazgos; usa --json para el detalle completo)")
                break
        print()
    if any(r["verdict"] == "MALICIOSO" for r in results):
        print("Acción: NO instales las skills 🔴. Revisa el detalle; usa 'scan --quarantine' para aislarlas,")
        print("o bórralas tú. Una skill no corre hasta que la invocas, pero sus instrucciones influyen en")
        print("Claude desde que está instalada.")


def cmd_list(_args):
    if not QDIR.exists():
        print("Cuarentena vacía (%s)" % QDIR)
        return 0
    rows = []
    for d in sorted(QDIR.iterdir()):
        mp = d / "_skill-guard.json"
        if mp.exists():
            m = json.loads(mp.read_text())
            rows.append(m)
    if not rows:
        print("Cuarentena vacía (%s)" % QDIR)
        return 0
    for m in rows:
        print("%s  %s  %s" % (m["id"], "RESTAURADA" if m.get("restored") else "retenida",
                              m["original_path"]))
        print("   motivo: %s · %s" % (m["reason"], m["quarantined_at"]))
    return 0


def cmd_restore(args):
    d = QDIR / args.id
    mp = d / "_skill-guard.json"
    if not mp.exists():
        print("No existe ese ID en cuarentena.", file=sys.stderr)
        return 3
    m = json.loads(mp.read_text())
    orig = Path(m["original_path"])
    inner = [x for x in d.iterdir() if x.name != "_skill-guard.json"]
    if not inner:
        print("Nada que restaurar.", file=sys.stderr)
        return 3
    orig.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(inner[0]), str(orig))
    m["restored"] = True
    m["restored_at"] = now()
    mp.write_text(json.dumps(m, indent=2, ensure_ascii=False))
    print("Restaurada a %s" % orig)
    return 0


def cmd_purge(args):
    if args.all:
        shutil.rmtree(QDIR, ignore_errors=True)
        print("Cuarentena purgada.")
        return 0
    if not args.id:
        print("Indica un ID o --all.", file=sys.stderr)
        return 3
    d = QDIR / args.id
    if not d.exists():
        print("No existe ese ID.", file=sys.stderr)
        return 3
    shutil.rmtree(d, ignore_errors=True)
    print("Borrada %s" % args.id)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="skill_guard.py", description="Analizador estático de skills para Claude.")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="analiza skills/plugins/repos")
    s.add_argument("paths", nargs="*", help="rutas a analizar (carpeta, .zip o .skill)")
    s.add_argument("--git", help="clona y analiza un repo (solo lectura; no lo ejecuta)")
    s.add_argument("--quarantine", action="store_true", help="aísla las skills MALICIOSO")
    s.add_argument("--json", action="store_true", help="salida JSON")
    s.add_argument("--strict", action="store_true", help="REVISAR también devuelve código !=0")
    sub.add_parser("list", help="lista la cuarentena")
    r = sub.add_parser("restore", help="restaura una skill de la cuarentena")
    r.add_argument("id")
    p = sub.add_parser("purge", help="borra de la cuarentena")
    p.add_argument("id", nargs="?")
    p.add_argument("--all", action="store_true")
    p.add_argument("--yes", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args)
    if args.cmd == "list":
        return cmd_list(args)
    if args.cmd == "restore":
        return cmd_restore(args)
    if args.cmd == "purge":
        return cmd_purge(args)
    ap.print_help()
    return 3


if __name__ == "__main__":
    sys.exit(main())
