# project-guardrails

Plugin de Claude Code para proteger tus proyectos de **página web y app** en México, en lo legal y en ciberseguridad. Tres skills que disparan solas cuando las necesitas, en cualquier chat nuevo, sin arrastrar el historial de otra conversación.

## Qué incluye

| Skill / comando | Qué hace |
| --- | --- |
| `/auditoria-legal` | Revisión legal por capas (contrato con tu cliente, cumplimiento del producto, jurisdicción MX/EE.UU./UE, sector salud/menores/pagos, kit documental). Verifica lo que cambia rápido con búsqueda web. |
| `/auditoria-seguridad` | Auditoría de seguridad pre-lanzamiento con OWASP Top 10:2025, leyendo el estado real por los conectores (RLS por tabla y advisors de Supabase, repo en GitHub, variables en Vercel). |
| `/skill-guard` | Escáner estático que vetea una skill/plugin/MCP o repo **antes** de instalarlo. Nunca ejecuta lo que analiza; detecta robo de credenciales, inyección en instrucciones y cargas ocultas, y pone en cuarentena. |

Las dos primeras generan un **documento por proyecto**. Usan tus conectores de GitHub, Supabase y Vercel para leer el estado real; si un conector no está, lo dicen y siguen.

## Instalar

1. Sube esta carpeta a un repositorio de GitHub tuyo (p. ej. `TU-USUARIO/project-guardrails`).
2. En cualquier sesión de Claude Code:
   ```
   /plugin marketplace add TU-USUARIO/project-guardrails
   /plugin install project-guardrails@synthalogic
   ```
3. Listo. Usa `/auditoria-legal`, `/auditoria-seguridad` o `/skill-guard`, o simplemente describe la tarea y la skill correspondiente se activa.

> Antes de subir: edita `author`/`homepage`/`owner` en `.claude-plugin/plugin.json` y `.claude-plugin/marketplace.json` con tus datos de GitHub. El nombre del marketplace (`synthalogic`) es el que va después de `@` al instalar.

## Nota de alcance

Estas skills ordenan, verifican y señalan vacíos; **no reemplazan a un abogado**. Lo eficiente es que un abogado valide una vez el contrato marco y las plantillas de aviso/términos; después el plugin las aplica proyecto por proyecto. La auditoría de seguridad es una revisión, no un pentest: para pruebas activas, apunta una herramienta como Strix a *staging*, nunca a producción ajena.

MIT.
