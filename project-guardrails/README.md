# project-guardrails

Plugin de Claude Code (y skills para Claude en la web/escritorio) para proteger tus proyectos de **página web, app y bots con IA** en México, en lo legal y en ciberseguridad. Tres skills que se activan solas cuando las necesitas, en cualquier chat nuevo.

## Qué incluye

| Skill / comando | Qué hace |
| --- | --- |
| `/auditoria-legal` | Revisión legal por capas (contrato con tu cliente, cumplimiento del producto, jurisdicción MX/EE.UU./UE, sector salud/menores/pagos, marketing saliente, kit documental). Verifica lo que cambia rápido con búsqueda web. |
| `/auditoria-seguridad` | Auditoría pre-lanzamiento con OWASP Top 10:2025, los 8 vectores estándar (RLS, pagos falsos, IDOR, webhooks…) y OWASP LLM Top 10 para bots. Lee el estado real por los conectores (Supabase, GitHub, Vercel). |
| `/skill-guard` | Escáner estático que vetea una skill/plugin/MCP o repo **antes** de instalarlo. Nunca ejecuta lo que analiza; detecta robo de credenciales, inyección en instrucciones, hooks, enlaces y cargas ocultas, y pone en cuarentena. |

## Instalar en Claude Code

```
/plugin marketplace add JDIpy/project-guardrails
/plugin install project-guardrails@synthalogic
```

`synthalogic` es el nombre del marketplace (definido en `.claude-plugin/marketplace.json` en la raíz del repo). Reinicia la sesión y usa `/auditoria-legal`, `/auditoria-seguridad` o `/skill-guard`, o describe la tarea y la skill se activa.

Para validar antes de publicar cambios: `claude plugin validate ./project-guardrails`.

## Instalar en Claude (web/escritorio)

Cada carpeta de `skills/` se puede subir como skill independiente (un `.zip`/`.skill` con la carpeta). Los comandos `/...` son solo de Claude Code; en Claude basta con pedir la tarea.

## Nota de alcance

Estas skills ordenan, verifican y señalan vacíos; **no reemplazan a un abogado**. Lo eficiente es que un abogado valide una vez el contrato marco y las plantillas de aviso/términos; después el plugin las aplica proyecto por proyecto. La auditoría de seguridad es una revisión, no un pentest: para pruebas activas, apunta una herramienta como Strix a *staging*, nunca a producción ajena.

`skill-guard` es una primera línea, no una garantía: una herramienta de seguridad legítima contiene las mismas cadenas que un ataque y puede salir en rojo; ésas se vetean leyéndolas y por reputación.

MIT.
