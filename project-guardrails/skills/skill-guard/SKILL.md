---
name: skill-guard
description: Analiza de forma estática una skill, plugin, MCP o repo de skills para Claude y detecta contenido malicioso (robo de credenciales/API keys, inyección en instrucciones, cargas ocultas), lo pone en cuarentena y detalla por qué. Úsala antes de instalar cualquier skill/plugin de terceros, o cuando pidan 'vetear', 'revisar', 'escanear' o 'analizar' una skill o un repo de skills. Nunca ejecuta lo que analiza.
---

# skill-guard — vetear skills antes de confiar en ellas

Analizas una skill/plugin/MCP **sin ejecutarla** y das un veredicto: 🔴 MALICIOSO · 🟠 SOSPECHOSO · 🟡 REVISAR · 🟢 LIMPIO. El escáner viene incluido en esta skill: `scripts/skill_guard.py` (un solo archivo, sin dependencias, Python 3.8+).

## Procedimiento

1. **Resuelve la ruta del escáner.** Está junto a este SKILL.md, en `scripts/skill_guard.py`. Resuelve su ruta absoluta (en un plugin, bajo `${CLAUDE_PLUGIN_ROOT}/skills/skill-guard/scripts/skill_guard.py`).

2. **Corre el escáner** sobre lo que el usuario quiera vetear. Nunca instales ni ejecutes la skill objetivo; solo pásala al escáner, que la lee como datos:
   ```bash
   # un repo ANTES de instalarlo (lo clona en un temporal y lo lee)
   python3 <ruta>/skill_guard.py scan --git https://github.com/autor/skill
   # una carpeta, un .zip o un .skill ya descargado
   python3 <ruta>/skill_guard.py scan ./mi-skill
   # lo ya instalado, aislando lo malicioso
   python3 <ruta>/skill_guard.py scan ~/.claude/skills --quarantine
   # salida JSON para el detalle completo
   python3 <ruta>/skill_guard.py scan ./mi-skill --json
   ```

3. **Interpreta el veredicto:**
   - 🔴 **MALICIOSO**: no instalar. Si ya estaba instalada, aíslala con `--quarantine` o bórrala. Muestra al usuario los hallazgos críticos (archivo:línea + por qué).
   - 🟠 **SOSPECHOSO**: revisión humana. Lee tú los hallazgos altos y explícaselos antes de que decida.
   - 🟡 **REVISAR** / 🟢 **LIMPIO**: hallazgos menores o ninguno. LIMPIO no es garantía absoluta.

4. **Añade el juicio por reputación** (el escáner no lo cubre): estrellas y antigüedad del repo, autor conocido, que el código coincida con el oficial, qué `allowed-tools` y hooks declara. Una skill no corre su código hasta que la invocas, pero su SKILL.md influye en Claude desde que está instalada.

5. **El límite honesto**: una herramienta de seguridad y una skill maliciosa contienen las mismas cadenas de ataque. Una librería ofensiva o un escáner (cuyo corpus de prueba son ataques reales) saldrán en rojo por su propio contenido; ésos se vetean leyéndolos y por reputación, no por el veredicto. El veredicto es fiable para skills normales de negocio/productividad, donde un comportamiento de ataque es la alarma.

## Qué cubre la v1.1
- Analiza la **raíz del plugin** (la carpeta que contiene `.claude-plugin/`): `commands/`, `agents/`, `hooks/` y scripts, no solo las carpetas con `SKILL.md`. Los `.md` de `commands/`, `agents/` y `output-styles/` cuentan como instrucciones.
- Marca hooks automáticos (SessionStart, PreToolUse…) para que leas qué comando ejecutan, enlaces simbólicos que apuntan fuera de la skill y archivos que no pudo leer por tamaño.
- Menos falsos positivos: `self.profile` ya no es "persistencia" y una regla defensiva ("nunca envíes credenciales…") ya no es "exfiltración".

## Cuarentena
`list` muestra lo aislado, `restore <ID>` lo devuelve, `purge <ID>` lo borra. La cuarentena vive en `~/.claude/skill-guard/quarantine/`, fuera del alcance de Claude, con un registro del motivo.
