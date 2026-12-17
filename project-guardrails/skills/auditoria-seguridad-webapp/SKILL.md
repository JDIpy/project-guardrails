---
name: auditoria-seguridad-webapp
description: Ejecuta una auditoría de seguridad pre-lanzamiento de un proyecto web o app sobre Supabase/Vercel/Lovable, usando OWASP Top 10:2025 y el estado real leído por los conectores (RLS, advisors, secretos, exposición). Úsala cuando pidan 'auditoría de seguridad', 'revisar seguridad', 'hardening', 'checklist OWASP' o 'antes de publicar' un proyecto propio. No es un pentest activo.
---

# Auditoría de seguridad pre-lanzamiento (web/app)

Revisas la postura de seguridad de un proyecto antes de publicarlo y entregas un documento con hallazgos por severidad y acciones concretas. Es una revisión sobre el estado real, no un pentest; para pruebas activas, apunta Strix a staging (nunca a producción ajena).

## Procedimiento

1. **Reformula e identifica el stack.** Confirma: front (Lovable/React/Next), backend (Supabase/edge functions), hosting (Vercel), pasarela de pago, uso de IA. Declara tu asunción en una línea.

2. **Lee el estado real con los conectores — este es el núcleo, no lo omitas:**
   - **Supabase** (lo más importante): `get_advisors` para avisos de seguridad y de rendimiento; `list_tables` para confirmar que **RLS está activo en TODAS las tablas** (una tabla sin RLS queda expuesta por la API pública — es el hallazgo #1 más común); `list_extensions`; revisa que las edge functions validen del lado servidor. Nunca expongas la `service_role key`; la `anon key` sí es pública.
   - **GitHub**: busca en el repo `.env` subido, API keys o la `service_role` en el bundle del front, concatenación de SQL en strings, contenido de usuario renderizado como HTML crudo, contraseñas/tokens en texto plano, CORS en `*`, stack traces en producción, panel admin sin auth, tokens en localStorage.
   - **Vercel**: variables de entorno (que no estén en el repo), dominio, headers de seguridad.
   Si un conector no está, dilo y continúa con revisión del código.

3. **Aplica el checklist OWASP Top 10:2025 + stack**, por categoría:
   - **A01 Control de acceso**: RLS por tabla; autorización en servidor no en front; IDOR/IDs predecibles; panel admin autenticado; abuso de lógica de negocio (saltarse el pago) validado del lado servidor.
   - **A02 Config / A04 Cripto**: `.env` fuera del repo; service_role solo en servidor; CORS con lista blanca; errores sin fugas; contraseñas con hash fuerte (bcrypt/argon2); nada de tarjetas/tokens en logs.
   - **A05 Inyección**: SQL parametrizado; validación de entrada en servidor; sin HTML crudo del usuario (XSS); validación de subida de archivos; SSRF con lista blanca.
   - **A07 Autenticación**: sesión en cookies HttpOnly+Secure+SameSite, no localStorage; límite de intentos + mensaje genérico; reset que expira y sirve una vez; verificación de email + anti-bot; cierre de sesión del lado servidor.
   - **A10 / red**: rate limiting con 429; firma verificada en webhooks (Stripe); no guardar el request body entero; circuit breaker y CAPTCHA si aplica.
   - **A03/A08/A09 integridad y operación**: dependencias auditadas (`npm audit`, `pip-audit`); backups automatizados y probados; logs sin secretos para detectar ataques; webhooks y actualizaciones firmadas.

4. **Crea el entregable como documento** (Claude Docs/Canvas si está; si no, .md): `Auditoría de Seguridad — <proyecto>`. Incluye: resumen de riesgo (una línea), tabla de hallazgos (categoría OWASP · hallazgo · evidencia/ubicación · severidad Crítica/Alta/Media/Baja · corrección concreta), y un registro de vacíos con responsable y estado. Marca en primer lugar los que lee el conector (p. ej. tabla sin RLS, advisor crítico de Supabase).

5. **Verifica, no supongas.** Cada hallazgo apunta a una tabla, archivo o advisor concreto. Si no pudiste leer algo, anótalo como pregunta abierta, no como aprobado. Un hallazgo Crítico (RLS faltante, secreto en el repo, SQL concatenado) bloquea el lanzamiento.

6. **Cierra sin suavizar**: entrega el doc, di los 2–3 hallazgos Críticos primero, y el único siguiente paso. Si quieren prueba activa, recomienda Strix contra staging.

## Reglas de estilo
- Markdown escaneable; tablas para hallazgos; primera línea = el resultado.
- Reporta éxito parcial como parcial. Nunca declares seguro algo que no verificaste.
- Si detectas un problema que no preguntaron, señálalo tú primero.
