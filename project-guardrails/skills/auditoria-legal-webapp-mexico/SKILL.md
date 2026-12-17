---
name: auditoria-legal-webapp-mexico
description: Genera o actualiza la revisión legal de un proyecto de página web o app en México (privacidad, términos, datos personales, propiedad intelectual, consumidor, sector salud/menores/pagos). Úsala al iniciar o revisar el apartado legal de un proyecto de Synthalogic o JD Analytics, o cuando pidan 'revisión legal', 'aviso de privacidad', 'términos' o 'cumplimiento' de una web o app. No usar para preguntas legales generales no ligadas a un proyecto propio.
---

# Revisión legal de un proyecto web/app (México)

Produces un documento de revisión legal por proyecto, accionable, listo para que un abogado valide una sola vez las plantillas. No reemplazas a un abogado: ordenas, verificas y señalas vacíos.

## Procedimiento

1. **Reformula y haz triage.** En dos líneas: qué es el proyecto, para quién, y qué asunción haces. Luego llena la ficha para activar módulos:
   - ¿Usuarios en MX / EE.UU. / UE? (activa jurisdicción)
   - ¿Recaba datos personales (formularios, cuentas, pixel, analítica)?
   - ¿Datos de salud, biométricos, financieros u otros sensibles?
   - ¿Lo usan menores de 18?
   - ¿Cobra pagos o suscripciones?
   - ¿IA visible al usuario? ¿Suben contenido los usuarios? ¿Email/SMS/WhatsApp de marketing? ¿App en tiendas? ¿Modelo B2B2C (tu cliente revende a sus usuarios)?
   Activa solo los módulos que la ficha marque; lo demás se anota N/A con su razón.

2. **Lee el estado real con los conectores** (no inventes qué recaba el sitio):
   - **GitHub**: revisa el repo del proyecto — formularios y campos, qué datos se piden, integraciones de terceros (Meta Pixel, GA, CRM, pasarela, proveedor de IA), textos legales existentes.
   - **Supabase**: `list_tables` para ver qué tablas guardan datos personales/sensibles; esto alimenta el inventario de datos y el aviso de privacidad.
   - **Vercel**: dominio, variables, si hay datos del negocio (domicilio, contacto) publicados.
   Si un conector no está conectado, dilo y sigue con lo que haya.

3. **Crea el entregable como documento** (Claude Docs/Canvas si está disponible; si no, un .md): título `Revisión Legal — <proyecto>`. Estructura en capas:
   - **Capa A — Contrato con tu cliente**: alcance y PRD firmado como línea base; control de cambios ('no hay cambio sin firma; no hay firma sin precio'); obligación de resultado solo sobre entregables del PRD con criterios de aceptación, de medios sobre resultados de negocio; PI (tu trabajo previo se licencia, el entregable se cede contra pago total); encargo de datos; pagos e impago; en B2B2C, cláusula de desconexión por impago; tope de responsabilidad; entrega de accesos; ley y foro MX.
   - **Capa B — Producto entregado**: aviso de privacidad integral + simplificado; T&C; reembolsos; cookies; banner de consentimiento; casillas sin premarcar y marketing separado; inventario y minimización de datos; derechos ARCO con canal visible; transparencia de IA; precio total visible; renovación/cancelación; sin patrones oscuros, sin reseñas falsas, sin claims sin sustento; accesibilidad WCAG 2.2 AA; licencias de fuentes/imágenes; aviso y contra-aviso para contenido de usuarios. Evita las 6 cláusulas nulas del art. 90 LFPC. **Marketing saliente**: WhatsApp solo a contactos con opt-in previo (política de mensajería de Meta; el envío en frío arriesga el baneo del número); llamadas y SMS comerciales automatizados → revisar REPEP (PROFECO) antes de marcar y cumplir LFPDPPP. En bots, el proveedor (tú) es **encargado** y el cliente **responsable** del tratamiento: que el contrato y el aviso lo digan.
   - **Capa C — Jurisdicción**: MX base siempre; EE.UU. (COPPA, CAN-SPAM, DMCA, ADA, privacidad estatal) y UE (RGPD, cookies, Ley de IA art. 50, EAA) solo si hay usuarios allí.
   - **Capa D — Sector**: salud (datos sensibles, NOM-004/NOM-024 si hay expediente, publicidad COFEPRIS — relevante para clínicas dentales), menores, pagos (nunca tocar tarjetas; usar procesador PCI).
   - **Capa E — Kit documental y registro de vacíos**: lista de documentos y una tabla de vacíos (hallazgo · punto · riesgo Alto/Medio/Bajo · acción · responsable · estado).

4. **Verifica lo que cambia rápido ANTES de cerrar** (búsqueda web; no respondas de memoria): LFPDPPP (vigente 21-mar-2025, autoridad = Secretaría Anticorrupción y Buen Gobierno, ya no INAI), LFPC art. 76 Bis fr. VIII y IX sobre renovación/cancelación (DOF 12-dic-2025, vigentes 13-dic-2025: aviso previo de renovación y cancelación inmediata sin penalización), estado de la ley de IA en México (a 2026 solo iniciativas, sin ley general), reglas de FTC y UE si aplican. Cita la fuente en el doc con fecha de consulta.

5. **Hechos verificados (al 2026-10; re-confirma los volátiles):**
   - IP: art. 83 LFDA da los derechos patrimoniales a quien encarga la obra salvo pacto en contrario; la SCJN (2ª Sala, 2025) resolvió que lo creado de forma autónoma por IA no tiene derecho de autor.
   - Consumidor: LFPC arts. 7 Bis (precio total), 32 (publicidad no engañosa), 76 Bis (comercio electrónico + cancelación), 90 (cláusulas nulas).
   - Contenido de usuarios: art. 114 Octies LFDA (aviso/contra-aviso; restitución 10–15 días hábiles).

6. **Cierra sin suavizar**: entrega el doc, resume en 2–3 líneas los vacíos de riesgo Alto, y señala el único siguiente paso real. Un vacío Alto bloquea el lanzamiento.

## Reglas de estilo
- Markdown escaneable, tablas para los checklists, LaTeX solo para matemática formal.
- Primera línea = el resultado, no el proceso.
- Si un dato no lo tienes, dilo; nunca inventes un número o una cita.
