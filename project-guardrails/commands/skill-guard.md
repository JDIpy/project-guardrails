---
description: Vetea una skill, plugin, MCP o repo de skills antes de instalarlo
---

Ejecuta la skill `skill-guard` sobre el objetivo indicado: $ARGUMENTS

El objetivo puede ser una URL de repo (usa `scan --git <url>`), una carpeta o un archivo `.zip`/`.skill` local, o lo ya instalado en `~/.claude/skills`. Nunca instales ni ejecutes la skill objetivo: solo pásala al escáner `scripts/skill_guard.py`, que la lee como datos. Muestra el veredicto y, si es MALICIOSO, los hallazgos críticos y la opción de `--quarantine`.
