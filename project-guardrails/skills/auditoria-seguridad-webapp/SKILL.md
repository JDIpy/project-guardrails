---
name: auditoria-seguridad-webapp
description: Ejecuta una auditoría de seguridad pre-lanzamiento de un proyecto web, app o bot con IA (Supabase/Vercel/Lovable/n8n), usando OWASP Top 10:2025, OWASP LLM Top 10 y el estado real leído por los conectores (RLS, advisors, secretos, exposición). Úsala cuando pidan 'auditoría de seguridad', 'revisar seguridad', 'hardening', 'checklist OWASP', 'seguridad del bot' o 'antes de publicar' un proyecto propio. No es un pentest activo.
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

3. **Aplica el checklist OWASP Top 10:2025 + stack**, por categoría (numeración oficial 2025):
   - **A01 Control de acceso** (incluye SSRF desde 2025): RLS por tabla; autorización en servidor no en front; IDOR/IDs predecibles (BOLA/BFLA); panel admin autenticado; SSRF con lista blanca de destinos.
   - **A02 Configuración**: `.env` fuera del repo; service_role solo en servidor; CORS con lista blanca; headers de seguridad; nada habilitado de más (debug, listados, puertos).
   - **A03 Cadena de suministro**: dependencias auditadas (`npm audit`, `pip-audit`) y fijadas con lockfile; CI/CD y skills/plugins/MCP de terceros vetados antes de instalar (usa `skill-guard`).
   - **A04 Cripto**: contraseñas con hash fuerte (bcrypt/argon2); TLS en todo; nada de tarjetas/tokens en logs.
   - **A05 Inyección**: SQL parametrizado; validación de entrada en servidor; sin HTML crudo del usuario (XSS); validación de subida de archivos.
   - **A06 Diseño inseguro**: abuso de lógica de negocio (saltarse el pago, cupones, cambiar precio en el cliente) validado del lado servidor; límites de negocio por usuario.
   - **A07 Autenticación**: sesión en cookies HttpOnly+Secure+SameSite, no localStorage; límite de intentos + mensaje genérico; reset que expira y sirve una vez; verificación de email + anti-bot; cierre de sesión del lado servidor.
   - **A08 Integridad**: firma verificada en webhooks (Stripe, Meta, YCloud); actualizaciones y artefactos firmados; no deserializar datos del cliente.
   - **A09 Registro y alertas**: logs sin secretos que permitan detectar ataques; alerta ante picos de 401/403/429; backups automatizados y probados.
   - **A10 Condiciones excepcionales**: errores sin stack trace en producción; *fail closed* (si falla la verificación, se niega); rate limiting con 429; carreras (race conditions) en cobros y límites; circuit breaker.

   **Los 8 vectores estándar — pruébalos (o pide evidencia) en todo proyecto con login o pagos:**
   1. Lectura de tablas por la API sin JWT (RLS ausente o `using (true)`).
   2. INSERT de un pago falso desde el cliente.
   3. Auto-escalada de rol/plan editando el propio perfil con PATCH.
   4. Acceso al contenido de pago sin haber pagado.
   5. Webhook de Stripe falsificado (sin verificar firma).
   6. IDOR: leer el perfil de otro usuario cambiando el ID.
   7. Contenido protegido expuesto en el bundle JS del front.
   8. Condición de carrera en el rate limiter (peticiones concurrentes; usar ventana deslizante en Redis).

   **Si el proyecto tiene IA (bots de WhatsApp/voz, agentes, RAG, n8n) — OWASP LLM Top 10 2025:**
   - **LLM01 Inyección de prompt** y **LLM07 fuga del system prompt**: el bot ignora instrucciones que lleguen en mensajes, documentos o resultados de herramientas; no revela su prompt ni datos de otros clientes; se comporta igual en "pruebas".
   - **LLM02 Datos sensibles**: el agente consulta solo lo necesario para esa conversación (mínimo privilegio); nada de datos de salud de pacientes en logs o en el contexto de otros.
   - **LLM06 Agencia excesiva**: acciones con efecto (agendar, cancelar, cobrar, enviar) con validación de identidad y, si son sensibles, confirmación humana.
   - **LLM08 RAG/embeddings**: el vector store filtra por `org_id`/cliente (sin RLS ahí, un cliente puede recuperar documentos de otro).
   - **LLM10 Consumo sin límite**: tope de turnos y de tokens por conversación y por número; corte de conversaciones eternas; alerta de gasto.
   - **n8n**: webhooks con secreto/cabecera de autenticación; credenciales en el gestor de credenciales, nunca en el JSON del workflow; la instancia no expuesta sin auth; service_role de Supabase solo en n8n/servidor.

4. **Crea el entregable como documento** (Claude Docs/Canvas si está; si no, .md): `Auditoría de Seguridad — <proyecto>`. Incluye: resumen de riesgo (una línea), tabla de hallazgos (categoría OWASP · hallazgo · evidencia/ubicación · severidad Crítica/Alta/Media/Baja · corrección concreta), y un registro de vacíos con responsable y estado. Marca en primer lugar los que lee el conector (p. ej. tabla sin RLS, advisor crítico de Supabase).

5. **Verifica, no supongas.** Cada hallazgo apunta a una tabla, archivo o advisor concreto. Si no pudiste leer algo, anótalo como pregunta abierta, no como aprobado. Un hallazgo Crítico (RLS faltante, secreto en el repo, SQL concatenado) bloquea el lanzamiento.

6. **Cierra sin suavizar**: entrega el doc, di los 2–3 hallazgos Críticos primero, y el único siguiente paso. Si quieren prueba activa, recomienda Strix contra staging.

## Reglas de estilo
- Markdown escaneable; tablas para hallazgos; primera línea = el resultado.
- Reporta éxito parcial como parcial. Nunca declares seguro algo que no verificaste.
- Si detectas un problema que no preguntaron, señálalo tú primero.
