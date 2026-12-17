---
description: Auditoría de seguridad pre-lanzamiento (OWASP 2025 + Supabase/Vercel)
---

Ejecuta la skill `auditoria-seguridad-webapp` para el proyecto indicado: $ARGUMENTS

Si no se indicó un proyecto, pregunta cuál (repo de GitHub y/o proyecto de Supabase) y qué conectores están disponibles, luego sigue el procedimiento de la skill: identificar el stack, leer el estado real (Supabase get_advisors y RLS por tabla, GitHub, Vercel), aplicar el checklist OWASP Top 10:2025, generar el documento con hallazgos por severidad y cerrar con los Críticos primero.
