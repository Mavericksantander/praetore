// praetore-mcp dashboard. Every value from the journal, the pending files
// and the policy is written with textContent, never as HTML.
"use strict";

const TOOLS = {
  es: {
    read_file: "Leer archivo", read_text_file: "Leer archivo", read_media_file: "Leer archivo multimedia",
    read_multiple_files: "Leer varios archivos", write_file: "Escribir archivo", edit_file: "Editar archivo",
    append_file: "Agregar a archivo", create_directory: "Crear carpeta", list_directory: "Listar carpeta",
    list_directory_with_sizes: "Listar carpeta con tamaños", directory_tree: "Ver árbol de carpetas",
    move_file: "Mover archivo", copy_file: "Copiar archivo", search_files: "Buscar archivos",
    get_file_info: "Ver información de archivo", list_allowed_directories: "Listar carpetas permitidas",
  },
  en: {
    read_file: "Read file", read_text_file: "Read file", read_media_file: "Read media file",
    read_multiple_files: "Read several files", write_file: "Write file", edit_file: "Edit file",
    append_file: "Append to file", create_directory: "Create folder", list_directory: "List folder",
    list_directory_with_sizes: "List folder with sizes", directory_tree: "View folder tree",
    move_file: "Move file", copy_file: "Copy file", search_files: "Search files",
    get_file_info: "Get file info", list_allowed_directories: "List allowed folders",
  },
  pt: {
    read_file: "Ler arquivo", read_text_file: "Ler arquivo", read_media_file: "Ler arquivo de mídia",
    read_multiple_files: "Ler vários arquivos", write_file: "Escrever arquivo", edit_file: "Editar arquivo",
    append_file: "Acrescentar ao arquivo", create_directory: "Criar pasta", list_directory: "Listar pasta",
    list_directory_with_sizes: "Listar pasta com tamanhos", directory_tree: "Ver árvore de pastas",
    move_file: "Mover arquivo", copy_file: "Copiar arquivo", search_files: "Buscar arquivos",
    get_file_info: "Ver informações do arquivo", list_allowed_directories: "Listar pastas permitidas",
  },
};

const I18N = {
  es: {
    nav_home: "Inicio", nav_live: "En vivo", nav_chain: "Cadena",
    sub_home: "El estado de tu agente, de un vistazo",
    sub_live: "Cada llamada a una herramienta, al momento en que se decide",
    sub_chain: "Los recibos en orden, unidos por su enlace hash",
    m_visual: "Visual", m_list: "Lista", m_diagram: "Diagrama",
    h_agent: "Agente", h_server: "Servidor", h_mode: "Modo", h_verified: "Recibos verificados", h_recent: "Últimas decisiones",
    h_allow: "Permitidas", h_deny: "Bloqueadas", h_pending: "Pendientes", h_pending_sub: "aviso sin firma",
    h_deny_sub: (n) => `+ ${n} denegadas, no bloqueadas`,
    h_verify_ok: (n) => `OK · ${n} recibos verificados`, h_verify_err: "verify no pudo correr",
    h_verify_unanchored: (n) => `UNANCHORED · ${n} recibos verificados, faltan heads: no es OK`,
    h_mode_mixed: (e, o) => `enforce y observe (${e} enforce, ${o} observe)`,
    h_empty: "Todavía no hay recibos. Aparecen cuando un cliente MCP llama a una herramienta a través de praetore-mcp wrap.",
    h_to_live: "Ver en vivo →", h_to_chain: "Ver la cadena →",
    l_cap_live: (n) => n === 1 ? "1 decisión en los últimos 15 minutos." : `${n} decisiones en los últimos 15 minutos.`,
    l_cap_quiet: (when) => `Sin decisiones en los últimos 15 minutos. La última fue ${when}.`,
    l_cap_empty: "Esperando la primera llamada a una herramienta.",
    l_more: (n) => `${n} decisiones anteriores en la cadena →`,
    l_allow: "PERMITIDA", l_deny: "BLOQUEADA", l_ask: "PIDIÓ APROBACIÓN",
    l_deny_ran: "DENEGADA · NO BLOQUEADA", l_deny_only: "DENEGADA",
    l_default_deny: "default deny: ninguna regla lo permite", l_rule: (id) => `regla ${id}`, l_guard: (g) => `comprobación del motor: ${g}`,
    l_observe: "observe: registrada, no aplicada",
    l_unverified: "verify falla", l_reason_more: "la razón sigue en el detalle del recibo: haz clic en la fila", h_server_note: "de los 40 recibos más recientes", c_receipt: "recibo",
    l_pending: "pendiente · aviso sin firma · verify no lo comprueba",
    l_label: (n, total) => `Vista en vivo: las ${n} decisiones más recientes de ${total}. La vista de lista tiene lo mismo.`,
    c_cap: (n, m) => `${n} de ${m} recibos en esta página, del más reciente al más antiguo.`,
    c_gap: (n) => n === 1 ? "1 recibo omitido por el filtro" : `${n} recibos omitidos por el filtro`,
    c_cut: "la cadena se corta aquí", c_newer: (n) => `${n} más recientes ↑`, c_older: (n) => `${n} anteriores ↓`,
    c_label: (n, m) => `Diagrama de la cadena: ${n} de ${m} recibos. La vista de lista tiene lo mismo.`,
    c_unreadable: "línea ilegible",
    f_seq: "seq", f_prev: "prev (enlace hash)", f_verified: "verify", f_evidence: "evidence_id",
    nav_operation: "Operación", nav_info: "Información",
    sub_operation: "Lo que tu agente está haciendo, en tiempo real",
    sub_info: "Registro, reglas y verificación de todo lo que hizo tu agente",
    decide_none: "Nada por decidir.",
    sec_live: "En vivo", see_log: "Ver registro completo →",
    it_log: "Registro", it_approvals: "Aprobaciones", it_policy: "Reglas", it_integrity: "Verificación", it_stats: "Estadísticas",
    tech_details: "Datos técnicos", home_dir: "Carpeta de datos",
    nav_overview: "Resumen", nav_approvals: "Aprobaciones", nav_activity: "Actividad",
    nav_policy: "Política", nav_integrity: "Integridad",
    sub_overview: "Qué hizo tu agente y qué decidió PRÆTORE",
    sub_approvals: "Acciones del agente que esperan una decisión humana",
    sub_activity: "Cada llamada a una herramienta, con su recibo firmado",
    sub_policy: "Las reglas que deciden cada llamada",
    sub_integrity: "La misma verificación que praetore-mcp verify",
    live: "En vivo", updated: (s) => `Actualizado ${s}`,
    mode_readonly: "Solo lectura",
    hero_ok_t: "Todo en orden.",
    hero_ok_d: (n) => `${n} acciones de tu agente registradas, firmadas y verificadas.`,
    hero_bad_t: "Algo no cuadra.",
    hero_bad_d: (f) => `La verificación del registro encontró ${f} problema(s).`,
    hero_err_t: "No pudimos verificar el registro.",
    hero_empty_t: "En silencio, por ahora.",
    hero_empty_d: "Cuando tu agente use una herramienta, la decisión aparecerá aquí.",
    see_integrity: "Ver detalles",
    cta_pending: (n) => n === 1 ? "Una acción espera tu decisión." : `${n} acciones esperan tu decisión.`,
    cta_sub: "Tu agente está en pausa hasta que la apruebes o la rechaces desde una terminal.",
    review: "Revisar",
    k_total: "Decisiones", k_allow: "Permitidas", k_deny: "Denegadas", k_ask: "Pidieron aprobación",
    pct: (p) => `${p}% del total`, k_total_foot: (n) => `${n} en modo enforce`,
    chart_title: "Actividad", chart_hours: "Últimas 24 horas, por hora", chart_days: "Últimos 14 días, por día",
    recent: "Actividad reciente", see_all: "Ver todo →",
    tools_title: "Herramientas más usadas", tools_sub: "Llamadas por herramienta",
    empty_recent: "Todavía no hay actividad.",
    d_ALLOW: "Permitida", d_DENY: "Denegada", d_REQUIRE_APPROVAL: "Pidió aprobación",
    e_blocked: "Bloqueada", e_not_applied: "Denegada · no bloqueada",
    ap_pending: "Esperando decisión", ap_expired: "Vencida", ap_held: "Retenida (sin decisión)", ap_approve: "Aprobada",
    ap_reject: "Rechazada", ap_executed: "Ejecutada tras aprobación", ap_would: "En enforce pediría aprobación",
    pend_none_t: "Nada pendiente.", pend_none_d: "No hay acciones esperando aprobación.",
    agent_wants: "El agente quiere", on_server: (s) => `en el servidor ${s}`,
    expires_in: (m, s) => `Vence en ${m} min ${s} s`,
    expires_at_text: (local, utc) => `Vence a las ${local} (hora local) / ${utc}`,
    ap_expired_unused: "Vencida: se aprobó pero no se ejecutó a tiempo", ap_approved_executed: "Aprobada y ejecutada",
    expired: "Vencida: ya no se puede aprobar",
    unsigned_tag: "Sin firma",
    unsigned_note: "Este aviso sale de approvals/pending: no está firmado y verify no lo comprueba. El recibo de la llamada retenida sí está firmado y verify lo comprueba.",
    sec_decide_n: (n) => `Por decidir (${n}, sin firma)`,
    exact_args: "Lo que hará exactamente",
    exact_args_hint: "Esto es exactamente lo que se firma y lo único que el agente podrá ejecutar.",
    approve: "Aprobar", reject: "Rechazar", view_receipt: "Ver recibo",
    history: "Historial", history_sub: "Llamadas que pidieron aprobación y cómo terminaron",
    history_none: "Aún no hay llamadas que hayan pedido aprobación.",
    cli_hint: "Para decidir, ejecuta uno de estos comandos en una terminal de este computador", copy_approve: "Copiar comando para aprobar",
    copy: "Copiar", copied: "Copiado",
    toast_pending: "Nueva acción esperando tu aprobación",
    l_cap_rows: (n, since) => n === 1 ? `Se muestra la más reciente, de ${since}.` : `Se muestran las ${n} más recientes, desde ${since}.`,
    hist_decided: "hora de la decisión humana", hist_held: "hora en que se retuvo",
    nav_sessions: "Sesiones", sub_sessions: "Los informes de cada sesión de wrap, para leer o descargar",
    s_none_t: "Aún no hay informes de sesión.", s_none_d: "wrap escribe un informe (JSON y PDF) en reports/ al cerrar cada sesión con recibos.",
    s_session: "Sesión", s_agent: "Agente", s_server: "Servidor", s_mode: "Modo", s_opened: "Apertura", s_closed: "Cierre",
    s_version: "Versión", s_decisions: "Decisiones (una por llamada, de los recibos firmados)",
    s_statuses: "Estado de las aprobaciones (de las llamadas retenidas; no son más llamadas)",
    d_allow: "ALLOW", d_deny: "DENY", d_held: "HELD", d_forwarded: "FORWARDED", d_would_ask: "WOULD ASK",
    a_approved: "APPROVED", a_rejected: "REJECTED", a_pending: "PENDING", a_expired: "EXPIRED",
    s_verify_ok: "verify OK", s_verify_unanchored: "verify UNANCHORED · faltan heads, no es OK", s_verify_fail: "verify FAIL", s_no_header: "sin cabecera legible",
    s_dl_pdf: "Descargar PDF", s_dl_json: "Descargar JSON", s_sha: "SHA-256 del JSON",
    s_no_pdf: "PDF no encontrado", s_no_json: "JSON no encontrado",
    s_regens: (n) => n === 1 ? "1 regeneración (praetore-mcp report), aparte del original" : `${n} regeneraciones (praetore-mcp report), aparte del original`,
    s_regen_at: "Escrita", s_original_missing: "El informe escrito al cierre no está en reports/.",
    s_note: "Un informe es una vista del journal: no firma nada y no prueba que una persona lo revisó. Solo es tamper-evident si comparas los heads con una copia guardada fuera de este equipo.",
    s_ready: (id) => `Informe listo · sesión ${id}`,
    toast_new: (n) => n === 1 ? "1 decisión nueva" : `${n} decisiones nuevas`,
    search_ph: "Buscar por archivo, herramienta, regla o id…",
    all: "Todas", all_tools: "Todas las herramientas", shown: (n, t) => `${n} de ${t}`,
    shown_range: (a, b, n) => `${a}-${b} de ${n}`, page_newer: "← Más recientes", page_older: "Más antiguos →",
    f_from: "Desde", f_to: "Hasta", f_search: "Buscar en los recibos", f_tool_label: "Herramienta", f_decision_label: "Decisión",
    empty_home_t: "Este home todavía no tiene recibos.",
    journal_unreadable_t: "No se pudo leer el journal.",
    empty_home_d: "Aparecen cuando un cliente MCP llama a una herramienta a través de praetore-mcp wrap.",
    c_when: "Cuándo", c_action: "Acción", c_server: "Servidor", c_result: "Resultado", c_rule: "Regla", c_verify: "Firma",
    default_deny: "Bloqueo por defecto",
    a_reload: "Recargar", a_close: "Cerrar", a_lang: "Idioma",
    why: "Por qué", why_signed: "La causa va firmada en el recibo.",
    why_rule: (id) => `Decidió la regla ${id}.`,
    why_unbound: (id) => `La regla ${id} coincidió pero no se pudo aplicar (falta la capacidad o el destino): se bloqueó.`,
    why_default: "Ninguna regla cubría la llamada: bloqueo por defecto.",
    why_guard: (g) => `La bloqueó una comprobación del motor fuera de las reglas (${g}).`,
    why_legacy: "Este recibo es anterior al registro firmado de la causa.",
    why_same: "La política actual es la misma con que se decidió. La regla dice:",
    why_changed: "La política cambió después de esta decisión: la regla de hoy puede ser otra.",
    unbound_short: (id) => `${id} (sin aplicar)`,
    verify_chip_ok: (n) => `verify OK · ${n}`, verify_chip_fail: (f) => `verify: ${f} falla(s)`, verify_chip_err: "verify no corrió", verify_chip_unanchored: "verify UNANCHORED",
    empty_filter_t: "Sin resultados", empty_filter_d: "Prueba con otro filtro.",
    tab_summary: "Resumen", tab_signatures: "Verificación", tab_paths: "Rutas", tab_json: "Datos técnicos",
    f_decision: "Decisión", f_rule: "Regla", f_mode: "Modo", f_server: "Servidor", f_tool: "Herramienta",
    f_local: "Hora local", f_utc: "UTC", f_approval: "Aprobación", f_policy: "Política (digest)",
    f_location: "Ubicación", args: "Argumentos", omitted: (b, h) => `(omitidos: ${b} bytes, sha256 ${h})`,
    sig_title: "Las tres firmas del recibo",
    sig_agent: "Agente (intent)", sig_attester: "Attester", sig_authority: "Autoridad",
    other_checks: "Otras comprobaciones de verify",
    chk_execution: "Lo que se ejecutó estaba permitido",
    chk_shape: "Forma HighAssurance (v2)", chk_authority_subject: "La autoridad nombra al agente",
    chk_audience: "Audiencia praetore-mcp", chk_mode: "praetore.mode válido",
    chain: "Encadenado", order_ok: "seq/prev siguen a la entrada anterior", unchained: "Entrada sin encadenar (versión anterior)",
    st_ok: "Válida", st_fail: "Falla", st_not_run: "No comprobada",
    path_desc: "Cómo resolvió PRÆTORE cada ruta en el disco antes de decidir.",
    path_none: "Este recibo no tiene path_check.", lexical: "Pedida", resolved: "Resuelta", status: "Estado",
    pol_active: "Política activa", pol_meta: (v, n) => `versión ${v} · ${n} reglas`,
    effect_Allow: "Permitir", effect_Deny: "Bloquear", effect_RequireApproval: "Pedir aprobación",
    any_tool: "cualquier herramienta", any_server: "en cualquier servidor", in_server: (s) => `en ${s}`,
    when: "cuando", and: "y",
    c_within: (k, v) => `${k} está dentro de ${v}`, c_exact: (k, v) => `${k} es ${v}`,
    c_prefix: (k, v) => `${k} empieza con ${v}`,
    rule_default_t: "Todo lo demás", rule_default_d: "Cualquier llamada que ninguna regla cubra se bloquea (default deny).",
    allow_all_tag: "Permite todo",
    pol_note: "Los procesos wrap leen la política al arrancar: reinicia tu cliente MCP después de cambiarla.",
    int_ok: "El journal está íntegro.", int_fail: "Se encontraron fallas",
    int_unanchored: "Las comprobaciones pasaron, pero faltan heads: no es OK.",
    verified_n: (ok, total, failed) => `${ok} de ${total} recibos verificados, ${failed} fallas`,
    head: "Journal head",
    head_text: (n, seq, u) => `${n} entradas encadenadas, próximo seq ${seq}, ${u} sin encadenar anteriores`,
    head_none: (c, u) => `Sin head (${c} encadenadas, ${u} sin encadenar)`,
    head_warn: "Guarda este head fuera de esta máquina y pásalo como --expected-head: sin él no se detectan entradas borradas al final del journal.",
    expected_head: (h) => `Comparado con --expected-head ${h}.`,
    expected_approval_head: (h) => `Comparado con --expected-approval-head ${h}.`,
    failures: "Fallas reportadas por verify",
    appr_journal: "Journal de aprobaciones",
    appr_text: (d, e) => `${d} decisiones, ${e} ejecuciones`, appr_none: "Todavía no hay decisiones de aprobación.",
    checked: "Qué comprueba verify",
    checked_list: (a, i) => [
      "Hash de integridad de cada recibo",
      `Firma del attester (${a})`,
      "Firma del intent del agente",
      `Firma de la autoridad contra ${i} a la hora de la decisión`,
      "Vínculo de praetore.mode",
      "Orden del journal (seq y enlace hash)",
      "Journal de aprobaciones: firma del aprobador, vínculo con la llamada retenida, vencimiento, un uso por aprobación (una aprobación cuya ejecución y cuyo recibo reenviado se recortan ambos del final de los journals puede volver a correr; pasa los dos heads guardados para detectarlo)",
    ],
    observe_note: "Un recibo observe registra una decisión que NO se aplicó.",
    verify_error: "verify no pudo correr",
    warn_allow_all: (rules, n) => `Tus reglas incluyen una que permite todo (${rules}): cualquier acción que no tenga una regla de bloqueo o de aprobación pasa sin control.`,
    note_allow_all: (rules) => `La política tiene una regla que permite todo (${rules}). Por ahora no hay recibos en modo enforce.`,
    policy_error: "No se pudo leer la política",
    load_error: "No se pudo cargar /api/state",
    unreadable: "Línea ilegible",
  },
  en: {
    nav_home: "Home", nav_live: "Live", nav_chain: "Chain",
    sub_home: "Your agent's state, at a glance",
    sub_live: "Each tool call, as it is decided",
    sub_chain: "The receipts in order, joined by their hash link",
    m_visual: "Visual", m_list: "List", m_diagram: "Diagram",
    h_agent: "Agent", h_server: "Server", h_mode: "Mode", h_verified: "Receipts verified", h_recent: "Latest decisions",
    h_allow: "Allowed", h_deny: "Blocked", h_pending: "Pending", h_pending_sub: "notice not signed",
    h_deny_sub: (n) => `+ ${n} denied, not blocked`,
    h_verify_ok: (n) => `OK · ${n} receipts verified`, h_verify_err: "verify could not run",
    h_verify_unanchored: (n) => `UNANCHORED · ${n} receipts verified, heads missing: not OK`,
    h_mode_mixed: (e, o) => `enforce and observe (${e} enforce, ${o} observe)`,
    h_empty: "No receipts yet. They appear when an MCP client calls a tool through praetore-mcp wrap.",
    h_to_live: "See it live →", h_to_chain: "See the chain →",
    l_cap_live: (n) => n === 1 ? "1 decision in the last 15 minutes." : `${n} decisions in the last 15 minutes.`,
    l_cap_quiet: (when) => `No decisions in the last 15 minutes. The last one was ${when}.`,
    l_cap_empty: "Waiting for the first tool call.",
    l_more: (n) => `${n} earlier decisions in the chain →`,
    l_allow: "ALLOWED", l_deny: "BLOCKED", l_ask: "ASKED FOR APPROVAL",
    l_deny_ran: "DENIED · NOT BLOCKED", l_deny_only: "DENIED",
    l_default_deny: "default deny: no rule allows it", l_rule: (id) => `rule ${id}`, l_guard: (g) => `engine check: ${g}`,
    l_observe: "observe: recorded, not applied",
    l_unverified: "verify fails", l_reason_more: "the reason continues in the receipt detail: click the row", h_server_note: "from the 40 most recent receipts", c_receipt: "receipt",
    l_pending: "pending · notice not signed · not checked by verify",
    l_label: (n, total) => `Live view: the ${n} most recent decisions of ${total}. The list view has the same.`,
    c_cap: (n, m) => `${n} of ${m} receipts on this page, newest to oldest.`,
    c_gap: (n) => n === 1 ? "1 receipt left out by the filter" : `${n} receipts left out by the filter`,
    c_cut: "the chain breaks here", c_newer: (n) => `${n} newer ↑`, c_older: (n) => `${n} older ↓`,
    c_label: (n, m) => `Chain diagram: ${n} of ${m} receipts. The list view has the same.`,
    c_unreadable: "unreadable line",
    f_seq: "seq", f_prev: "prev (hash link)", f_verified: "verify", f_evidence: "evidence_id",
    nav_operation: "Operation", nav_info: "Information",
    sub_operation: "What your agent is doing, in real time",
    sub_info: "Log, rules and verification of everything your agent did",
    decide_none: "Nothing to decide.",
    sec_live: "Live", see_log: "See the full log →",
    it_log: "Log", it_approvals: "Approvals", it_policy: "Rules", it_integrity: "Verification", it_stats: "Statistics",
    tech_details: "Technical data", home_dir: "Data folder",
    nav_overview: "Overview", nav_approvals: "Approvals", nav_activity: "Activity",
    nav_policy: "Policy", nav_integrity: "Integrity",
    sub_overview: "What your agent did and what PRÆTORE decided",
    sub_approvals: "Agent actions waiting for a human decision",
    sub_activity: "Every tool call, with its signed receipt",
    sub_policy: "The rules that decide each call",
    sub_integrity: "The same verification as praetore-mcp verify",
    live: "Live", updated: (s) => `Updated ${s}`,
    mode_readonly: "Read-only",
    hero_ok_t: "All in order.",
    hero_ok_d: (n) => `${n} actions by your agent recorded, signed and verified.`,
    hero_bad_t: "Something does not add up.",
    hero_bad_d: (f) => `Verifying the log found ${f} problem(s).`,
    hero_err_t: "We could not verify the log.",
    hero_empty_t: "Quiet, for now.",
    hero_empty_d: "When your agent uses a tool, the decision will show up here.",
    see_integrity: "See details",
    cta_pending: (n) => n === 1 ? "One action is waiting for you." : `${n} actions are waiting for you.`,
    cta_sub: "Your agent is paused until you approve or reject it from a terminal.",
    review: "Review",
    k_total: "Decisions", k_allow: "Allowed", k_deny: "Denied", k_ask: "Asked for approval",
    pct: (p) => `${p}% of total`, k_total_foot: (n) => `${n} in enforce mode`,
    chart_title: "Activity", chart_hours: "Last 24 hours, by hour", chart_days: "Last 14 days, by day",
    recent: "Recent activity", see_all: "View all →",
    tools_title: "Most used tools", tools_sub: "Calls per tool",
    empty_recent: "No activity yet.",
    d_ALLOW: "Allowed", d_DENY: "Denied", d_REQUIRE_APPROVAL: "Asked for approval",
    e_blocked: "Blocked", e_not_applied: "Denied · not blocked",
    ap_pending: "Waiting for decision", ap_expired: "Expired", ap_held: "Held (no decision)", ap_approve: "Approved",
    ap_reject: "Rejected", ap_executed: "Executed after approval", ap_would: "Enforce would ask",
    pend_none_t: "Nothing pending.", pend_none_d: "No actions are waiting for approval.",
    agent_wants: "The agent wants to", on_server: (s) => `on server ${s}`,
    expires_in: (m, s) => `Expires in ${m} min ${s} s`,
    expires_at_text: (local, utc) => `Expires at ${local} (local time) / ${utc}`,
    ap_expired_unused: "Expired: approved but not executed in time", ap_approved_executed: "Approved and executed",
    expired: "Expired: it can no longer be approved",
    unsigned_tag: "Not signed",
    unsigned_note: "This notice comes from approvals/pending: it is not signed and verify does not check it. The receipt of the held call is signed and verify checks it.",
    sec_decide_n: (n) => `To decide (${n}, not signed)`,
    exact_args: "Exactly what it will do",
    exact_args_hint: "This is exactly what gets signed and the only call the agent will be able to run.",
    approve: "Approve", reject: "Reject", view_receipt: "View receipt",
    history: "History", history_sub: "Calls that asked for approval and how they ended",
    history_none: "No call has asked for approval yet.",
    cli_hint: "To decide, run one of these commands in a terminal on this computer", copy_approve: "Copy approve command",
    copy: "Copy", copied: "Copied",
    toast_pending: "New action waiting for your approval",
    l_cap_rows: (n, since) => n === 1 ? `Showing the newest one, from ${since}.` : `Showing the ${n} newest, since ${since}.`,
    hist_decided: "time of the human decision", hist_held: "time it was held",
    nav_sessions: "Sessions", sub_sessions: "The report of each wrap session, to read or download",
    s_none_t: "No session reports yet.", s_none_d: "wrap writes a report (JSON and PDF) in reports/ when each session with receipts ends.",
    s_session: "Session", s_agent: "Agent", s_server: "Server", s_mode: "Mode", s_opened: "Opened", s_closed: "Closed",
    s_version: "Version", s_decisions: "Decisions (one per call, from the signed receipts)",
    s_statuses: "Approval status (of the held calls; not more calls)",
    d_allow: "ALLOW", d_deny: "DENY", d_held: "HELD", d_forwarded: "FORWARDED", d_would_ask: "WOULD ASK",
    a_approved: "APPROVED", a_rejected: "REJECTED", a_pending: "PENDING", a_expired: "EXPIRED",
    s_verify_ok: "verify OK", s_verify_unanchored: "verify UNANCHORED · heads missing, not OK", s_verify_fail: "verify FAIL", s_no_header: "no readable header",
    s_dl_pdf: "Download PDF", s_dl_json: "Download JSON", s_sha: "SHA-256 of the JSON",
    s_no_pdf: "PDF not found", s_no_json: "JSON not found",
    s_regens: (n) => n === 1 ? "1 regeneration (praetore-mcp report), apart from the original" : `${n} regenerations (praetore-mcp report), apart from the original`,
    s_regen_at: "Written", s_original_missing: "The report written at close is not in reports/.",
    s_note: "A report is a view of the journal: it signs nothing and does not prove that a person reviewed it. It is tamper-evident only when you compare the heads with a copy kept off this machine.",
    s_ready: (id) => `Report ready · session ${id}`,
    toast_new: (n) => n === 1 ? "1 new decision" : `${n} new decisions`,
    search_ph: "Search by file, tool, rule or id…",
    all: "All", all_tools: "All tools", shown: (n, t) => `${n} of ${t}`,
    shown_range: (a, b, n) => `${a}-${b} of ${n}`, page_newer: "← Newer", page_older: "Older →",
    f_from: "From", f_to: "To", f_search: "Search the receipts", f_tool_label: "Tool", f_decision_label: "Decision",
    empty_home_t: "This home has no receipts yet.",
    journal_unreadable_t: "The journal could not be read.",
    empty_home_d: "They appear when an MCP client calls a tool through praetore-mcp wrap.",
    c_when: "When", c_action: "Action", c_server: "Server", c_result: "Result", c_rule: "Rule", c_verify: "Signature",
    default_deny: "Default deny",
    a_reload: "Reload", a_close: "Close", a_lang: "Language",
    why: "Why", why_signed: "The cause is signed in the receipt.",
    why_rule: (id) => `Rule ${id} decided.`,
    why_unbound: (id) => `Rule ${id} matched but could not apply (capability or target missing): denied.`,
    why_default: "No rule covered the call: default deny.",
    why_guard: (g) => `An engine check outside the rules denied it (${g}).`,
    why_legacy: "This receipt predates the signed record of the cause.",
    why_same: "The current policy is the one it was decided under. The rule says:",
    why_changed: "The policy changed after this decision: today's rule may differ.",
    unbound_short: (id) => `${id} (not applied)`,
    verify_chip_ok: (n) => `verify OK · ${n}`, verify_chip_fail: (f) => `verify: ${f} failure(s)`, verify_chip_err: "verify did not run", verify_chip_unanchored: "verify UNANCHORED",
    empty_filter_t: "No results", empty_filter_d: "Try another filter.",
    tab_summary: "Summary", tab_signatures: "Verification", tab_paths: "Paths", tab_json: "Technical data",
    f_decision: "Decision", f_rule: "Rule", f_mode: "Mode", f_server: "Server", f_tool: "Tool",
    f_local: "Local time", f_utc: "UTC", f_approval: "Approval", f_policy: "Policy (digest)",
    f_location: "Location", args: "Arguments", omitted: (b, h) => `(omitted: ${b} bytes, sha256 ${h})`,
    sig_title: "The receipt's three signatures",
    sig_agent: "Agent (intent)", sig_attester: "Attester", sig_authority: "Authority",
    other_checks: "Other verify checks",
    chk_execution: "What ran was permitted",
    chk_shape: "HighAssurance (v2) shape", chk_authority_subject: "Authority names the agent",
    chk_audience: "praetore-mcp audience", chk_mode: "Valid praetore.mode",
    chain: "Chain", order_ok: "seq/prev follow the previous entry", unchained: "Unchained entry (earlier version)",
    st_ok: "Valid", st_fail: "Failed", st_not_run: "Not checked",
    path_desc: "How PRÆTORE resolved each path on disk before deciding.",
    path_none: "This receipt has no path_check.", lexical: "Requested", resolved: "Resolved", status: "Status",
    pol_active: "Active policy", pol_meta: (v, n) => `version ${v} · ${n} rules`,
    effect_Allow: "Allow", effect_Deny: "Block", effect_RequireApproval: "Ask for approval",
    any_tool: "any tool", any_server: "on any server", in_server: (s) => `on ${s}`,
    when: "when", and: "and",
    c_within: (k, v) => `${k} is inside ${v}`, c_exact: (k, v) => `${k} is ${v}`,
    c_prefix: (k, v) => `${k} starts with ${v}`,
    rule_default_t: "Everything else", rule_default_d: "Any call no rule covers is blocked (default deny).",
    allow_all_tag: "Allows everything",
    pol_note: "wrap processes read the policy when they start: restart your MCP client after changing it.",
    int_ok: "The journal is intact.", int_fail: "Failures found",
    int_unanchored: "The checks passed, but heads are missing: not OK.",
    verified_n: (ok, total, failed) => `${ok} of ${total} receipts verified, ${failed} failures`,
    head: "Journal head",
    head_text: (n, seq, u) => `${n} chained entries, next seq ${seq}, ${u} unchained earlier entries`,
    head_none: (c, u) => `No head (${c} chained, ${u} unchained)`,
    head_warn: "Keep this head outside this machine and pass it as --expected-head: without it, entries removed at the end of the journal are not detected.",
    expected_head: (h) => `Compared with --expected-head ${h}.`,
    expected_approval_head: (h) => `Compared with --expected-approval-head ${h}.`,
    failures: "Failures reported by verify",
    appr_journal: "Approval journal",
    appr_text: (d, e) => `${d} decision(s), ${e} execution(s)`, appr_none: "No approval decisions yet.",
    checked: "What verify checks",
    checked_list: (a, i) => [
      "Integrity hash of each receipt",
      `Attester signature (${a})`,
      "Agent intent signature",
      `Authority signature against ${i} at decision time`,
      "praetore.mode binding",
      "Journal order (seq and hash link)",
      "Approval journal: approver signature, binding to the held call, expiry, one use per approval (an approval whose execution and forwarded receipt are both cut from the end of the journals can run again; pass both saved heads to detect it)",
    ],
    observe_note: "An observe receipt records a decision that was NOT enforced.",
    verify_error: "verify could not run",
    warn_allow_all: (rules, n) => `Your rules include one that allows everything (${rules}): any action without a block or approval rule goes through unchecked.`,
    note_allow_all: (rules) => `The policy has an allow-all rule (${rules}). There are no enforce receipts yet.`,
    policy_error: "Cannot read the policy",
    load_error: "Cannot load /api/state",
    unreadable: "Unreadable line",
  },
  pt: {
    nav_home: "Início", nav_live: "Ao vivo", nav_chain: "Cadeia",
    sub_home: "O estado do seu agente, num relance",
    sub_live: "Cada chamada a uma ferramenta, no momento em que é decidida",
    sub_chain: "Os recibos em ordem, unidos pelo seu link hash",
    m_visual: "Visual", m_list: "Lista", m_diagram: "Diagrama",
    h_agent: "Agente", h_server: "Servidor", h_mode: "Modo", h_verified: "Recibos verificados", h_recent: "Últimas decisões",
    h_allow: "Permitidas", h_deny: "Bloqueadas", h_pending: "Pendentes", h_pending_sub: "aviso sem assinatura",
    h_deny_sub: (n) => `+ ${n} negadas, não bloqueadas`,
    h_verify_ok: (n) => `OK · ${n} recibos verificados`, h_verify_err: "o verify não pôde rodar",
    h_verify_unanchored: (n) => `UNANCHORED · ${n} recibos verificados, faltam heads: não é OK`,
    h_mode_mixed: (e, o) => `enforce e observe (${e} enforce, ${o} observe)`,
    h_empty: "Ainda não há recibos. Eles aparecem quando um cliente MCP chama uma ferramenta através de praetore-mcp wrap.",
    h_to_live: "Ver ao vivo →", h_to_chain: "Ver a cadeia →",
    l_cap_live: (n) => n === 1 ? "1 decisão nos últimos 15 minutos." : `${n} decisões nos últimos 15 minutos.`,
    l_cap_quiet: (when) => `Sem decisões nos últimos 15 minutos. A última foi ${when}.`,
    l_cap_empty: "Esperando a primeira chamada a uma ferramenta.",
    l_more: (n) => `${n} decisões anteriores na cadeia →`,
    l_allow: "PERMITIDA", l_deny: "BLOQUEADA", l_ask: "PEDIU APROVAÇÃO",
    l_deny_ran: "NEGADA · NÃO BLOQUEADA", l_deny_only: "NEGADA",
    l_default_deny: "default deny: nenhuma regra a permite", l_rule: (id) => `regra ${id}`, l_guard: (g) => `verificação do motor: ${g}`,
    l_observe: "observe: registrada, não aplicada",
    l_unverified: "verify falha", l_reason_more: "o motivo continua no detalhe do recibo: clique na linha", h_server_note: "dos 40 recibos mais recentes", c_receipt: "recibo",
    l_pending: "pendente · aviso sem assinatura · o verify não o verifica",
    l_label: (n, total) => `Vista ao vivo: as ${n} decisões mais recentes de ${total}. A vista de lista tem o mesmo.`,
    c_cap: (n, m) => `${n} de ${m} recibos nesta página, do mais recente ao mais antigo.`,
    c_gap: (n) => n === 1 ? "1 recibo omitido pelo filtro" : `${n} recibos omitidos pelo filtro`,
    c_cut: "a cadeia se corta aqui", c_newer: (n) => `${n} mais recentes ↑`, c_older: (n) => `${n} anteriores ↓`,
    c_label: (n, m) => `Diagrama da cadeia: ${n} de ${m} recibos. A vista de lista tem o mesmo.`,
    c_unreadable: "linha ilegível",
    f_seq: "seq", f_prev: "prev (link hash)", f_verified: "verify", f_evidence: "evidence_id",
    nav_operation: "Operação", nav_info: "Informação",
    sub_operation: "O que seu agente está fazendo, em tempo real",
    sub_info: "Registro, regras e verificação de tudo o que seu agente fez",
    decide_none: "Nada para decidir.",
    sec_live: "Ao vivo", see_log: "Ver registro completo →",
    it_log: "Registro", it_approvals: "Aprovações", it_policy: "Regras", it_integrity: "Verificação", it_stats: "Estatísticas",
    tech_details: "Dados técnicos", home_dir: "Pasta de dados",
    nav_overview: "Resumo", nav_approvals: "Aprovações", nav_activity: "Atividade",
    nav_policy: "Política", nav_integrity: "Integridade",
    sub_overview: "O que seu agente fez e o que o PRÆTORE decidiu",
    sub_approvals: "Ações do agente aguardando uma decisão humana",
    sub_activity: "Cada chamada de ferramenta, com seu recibo assinado",
    sub_policy: "As regras que decidem cada chamada",
    sub_integrity: "A mesma verificação do praetore-mcp verify",
    live: "Ao vivo", updated: (s) => `Atualizado ${s}`,
    mode_readonly: "Somente leitura",
    hero_ok_t: "Tudo em ordem.",
    hero_ok_d: (n) => `${n} ações do seu agente registradas, assinadas e verificadas.`,
    hero_bad_t: "Algo não confere.",
    hero_bad_d: (f) => `A verificação do registro encontrou ${f} problema(s).`,
    hero_err_t: "Não conseguimos verificar o registro.",
    hero_empty_t: "Em silêncio, por enquanto.",
    hero_empty_d: "Quando seu agente usar uma ferramenta, a decisão aparecerá aqui.",
    see_integrity: "Ver detalhes",
    cta_pending: (n) => n === 1 ? "Uma ação aguarda sua decisão." : `${n} ações aguardam sua decisão.`,
    cta_sub: "Seu agente está em pausa até você aprovar ou rejeitar em um terminal.",
    review: "Revisar",
    k_total: "Decisões", k_allow: "Permitidas", k_deny: "Negadas", k_ask: "Pediram aprovação",
    pct: (p) => `${p}% do total`, k_total_foot: (n) => `${n} em modo enforce`,
    chart_title: "Atividade", chart_hours: "Últimas 24 horas, por hora", chart_days: "Últimos 14 dias, por dia",
    recent: "Atividade recente", see_all: "Ver tudo →",
    tools_title: "Ferramentas mais usadas", tools_sub: "Chamadas por ferramenta",
    empty_recent: "Ainda não há atividade.",
    d_ALLOW: "Permitida", d_DENY: "Negada", d_REQUIRE_APPROVAL: "Pediu aprovação",
    e_blocked: "Bloqueada", e_not_applied: "Negada · não bloqueada",
    ap_pending: "Aguardando decisão", ap_expired: "Vencida", ap_held: "Retida (sem decisão)", ap_approve: "Aprovada",
    ap_reject: "Rejeitada", ap_executed: "Executada após aprovação", ap_would: "Em enforce pediria aprovação",
    pend_none_t: "Nada pendente.", pend_none_d: "Não há ações aguardando aprovação.",
    agent_wants: "O agente quer", on_server: (s) => `no servidor ${s}`,
    expires_in: (m, s) => `Expira em ${m} min ${s} s`,
    expires_at_text: (local, utc) => `Expira às ${local} (hora local) / ${utc}`,
    ap_expired_unused: "Expirada: aprovada mas não executada a tempo", ap_approved_executed: "Aprovada e executada",
    expired: "Expirada: não pode mais ser aprovada",
    unsigned_tag: "Sem assinatura",
    unsigned_note: "Este aviso vem de approvals/pending: não está assinado e o verify não o verifica. O recibo da chamada retida está assinado e o verify o verifica.",
    sec_decide_n: (n) => `Para decidir (${n}, sem assinatura)`,
    exact_args: "O que fará exatamente",
    exact_args_hint: "Isto é exatamente o que é assinado e a única chamada que o agente poderá executar.",
    approve: "Aprovar", reject: "Rejeitar", view_receipt: "Ver recibo",
    history: "Histórico", history_sub: "Chamadas que pediram aprovação e como terminaram",
    history_none: "Nenhuma chamada pediu aprovação ainda.",
    cli_hint: "Para decidir, execute um destes comandos em um terminal deste computador", copy_approve: "Copiar comando para aprovar",
    copy: "Copiar", copied: "Copiado",
    toast_pending: "Nova ação aguardando sua aprovação",
    l_cap_rows: (n, since) => n === 1 ? `Mostra-se a mais recente, de ${since}.` : `Mostram-se as ${n} mais recentes, desde ${since}.`,
    hist_decided: "hora da decisão humana", hist_held: "hora em que foi retida",
    nav_sessions: "Sessões", sub_sessions: "O relatório de cada sessão do wrap, para ler ou baixar",
    s_none_t: "Ainda não há relatórios de sessão.", s_none_d: "O wrap escreve um relatório (JSON e PDF) em reports/ ao fechar cada sessão com recibos.",
    s_session: "Sessão", s_agent: "Agente", s_server: "Servidor", s_mode: "Modo", s_opened: "Abertura", s_closed: "Fechamento",
    s_version: "Versão", s_decisions: "Decisões (uma por chamada, dos recibos assinados)",
    s_statuses: "Estado das aprovações (das chamadas retidas; não são mais chamadas)",
    d_allow: "ALLOW", d_deny: "DENY", d_held: "HELD", d_forwarded: "FORWARDED", d_would_ask: "WOULD ASK",
    a_approved: "APPROVED", a_rejected: "REJECTED", a_pending: "PENDING", a_expired: "EXPIRED",
    s_verify_ok: "verify OK", s_verify_unanchored: "verify UNANCHORED · faltam heads, não é OK", s_verify_fail: "verify FAIL", s_no_header: "sem cabeçalho legível",
    s_dl_pdf: "Baixar PDF", s_dl_json: "Baixar JSON", s_sha: "SHA-256 do JSON",
    s_no_pdf: "PDF não encontrado", s_no_json: "JSON não encontrado",
    s_regens: (n) => n === 1 ? "1 regeneração (praetore-mcp report), à parte do original" : `${n} regenerações (praetore-mcp report), à parte do original`,
    s_regen_at: "Escrita", s_original_missing: "O relatório escrito no fechamento não está em reports/.",
    s_note: "Um relatório é uma vista do journal: não assina nada e não prova que uma pessoa o revisou. Só é tamper-evident se você comparar os heads com uma cópia guardada fora deste computador.",
    s_ready: (id) => `Relatório pronto · sessão ${id}`,
    toast_new: (n) => n === 1 ? "1 decisão nova" : `${n} decisões novas`,
    search_ph: "Buscar por arquivo, ferramenta, regra ou id…",
    all: "Todas", all_tools: "Todas as ferramentas", shown: (n, t) => `${n} de ${t}`,
    shown_range: (a, b, n) => `${a}-${b} de ${n}`, page_newer: "← Mais recentes", page_older: "Mais antigos →",
    f_from: "De", f_to: "Até", f_search: "Buscar nos recibos", f_tool_label: "Ferramenta", f_decision_label: "Decisão",
    empty_home_t: "Este home ainda não tem recibos.",
    journal_unreadable_t: "Não foi possível ler o journal.",
    empty_home_d: "Eles aparecem quando um cliente MCP chama uma ferramenta através de praetore-mcp wrap.",
    c_when: "Quando", c_action: "Ação", c_server: "Servidor", c_result: "Resultado", c_rule: "Regra", c_verify: "Assinatura",
    default_deny: "Bloqueio padrão",
    a_reload: "Recarregar", a_close: "Fechar", a_lang: "Idioma",
    why: "Por quê", why_signed: "A causa vai assinada no recibo.",
    why_rule: (id) => `A regra ${id} decidiu.`,
    why_unbound: (id) => `A regra ${id} coincidiu mas não pôde ser aplicada (falta a capacidade ou o destino): foi bloqueada.`,
    why_default: "Nenhuma regra cobria a chamada: bloqueio padrão.",
    why_guard: (g) => `Uma verificação do motor fora das regras a bloqueou (${g}).`,
    why_legacy: "Este recibo é anterior ao registro assinado da causa.",
    why_same: "A política atual é a mesma com que se decidiu. A regra diz:",
    why_changed: "A política mudou depois desta decisão: a regra de hoje pode ser outra.",
    unbound_short: (id) => `${id} (não aplicada)`,
    verify_chip_ok: (n) => `verify OK · ${n}`, verify_chip_fail: (f) => `verify: ${f} falha(s)`, verify_chip_err: "verify não rodou", verify_chip_unanchored: "verify UNANCHORED",
    empty_filter_t: "Sem resultados", empty_filter_d: "Tente outro filtro.",
    tab_summary: "Resumo", tab_signatures: "Verificação", tab_paths: "Caminhos", tab_json: "Dados técnicos",
    f_decision: "Decisão", f_rule: "Regra", f_mode: "Modo", f_server: "Servidor", f_tool: "Ferramenta",
    f_local: "Hora local", f_utc: "UTC", f_approval: "Aprovação", f_policy: "Política (digest)",
    f_location: "Localização", args: "Argumentos", omitted: (b, h) => `(omitidos: ${b} bytes, sha256 ${h})`,
    sig_title: "As três assinaturas do recibo",
    sig_agent: "Agente (intent)", sig_attester: "Attester", sig_authority: "Autoridade",
    other_checks: "Outras verificações do verify",
    chk_execution: "O que foi executado era permitido",
    chk_shape: "Forma HighAssurance (v2)", chk_authority_subject: "A autoridade nomeia o agente",
    chk_audience: "Audiência praetore-mcp", chk_mode: "praetore.mode válido",
    chain: "Encadeamento", order_ok: "seq/prev seguem a entrada anterior", unchained: "Entrada não encadeada (versão anterior)",
    st_ok: "Válida", st_fail: "Falha", st_not_run: "Não verificada",
    path_desc: "Como o PRÆTORE resolveu cada caminho no disco antes de decidir.",
    path_none: "Este recibo não tem path_check.", lexical: "Pedido", resolved: "Resolvido", status: "Estado",
    pol_active: "Política ativa", pol_meta: (v, n) => `versão ${v} · ${n} regras`,
    effect_Allow: "Permitir", effect_Deny: "Bloquear", effect_RequireApproval: "Pedir aprovação",
    any_tool: "qualquer ferramenta", any_server: "em qualquer servidor", in_server: (s) => `em ${s}`,
    when: "quando", and: "e",
    c_within: (k, v) => `${k} está dentro de ${v}`, c_exact: (k, v) => `${k} é ${v}`,
    c_prefix: (k, v) => `${k} começa com ${v}`,
    rule_default_t: "Todo o resto", rule_default_d: "Qualquer chamada que nenhuma regra cubra é bloqueada (default deny).",
    allow_all_tag: "Permite tudo",
    pol_note: "Os processos wrap leem a política ao iniciar: reinicie seu cliente MCP depois de alterá-la.",
    int_ok: "O journal está íntegro.", int_fail: "Foram encontradas falhas",
    int_unanchored: "As verificações passaram, mas faltam heads: não é OK.",
    verified_n: (ok, total, failed) => `${ok} de ${total} recibos verificados, ${failed} falhas`,
    head: "Journal head",
    head_text: (n, seq, u) => `${n} entradas encadeadas, próximo seq ${seq}, ${u} não encadeadas anteriores`,
    head_none: (c, u) => `Sem head (${c} encadeadas, ${u} não encadeadas)`,
    head_warn: "Guarde este head fora desta máquina e passe-o como --expected-head: sem ele, entradas apagadas no fim do journal não são detectadas.",
    expected_head: (h) => `Comparado com --expected-head ${h}.`,
    expected_approval_head: (h) => `Comparado com --expected-approval-head ${h}.`,
    failures: "Falhas reportadas pelo verify",
    appr_journal: "Journal de aprovações",
    appr_text: (d, e) => `${d} decisões, ${e} execuções`, appr_none: "Ainda não há decisões de aprovação.",
    checked: "O que o verify confere",
    checked_list: (a, i) => [
      "Hash de integridade de cada recibo",
      `Assinatura do attester (${a})`,
      "Assinatura do intent do agente",
      `Assinatura da autoridade contra ${i} na hora da decisão`,
      "Vínculo de praetore.mode",
      "Ordem do journal (seq e link hash)",
      "Journal de aprovações: assinatura do aprovador, vínculo com a chamada retida, expiração, um uso por aprovação (uma aprovação cuja execução e cujo recibo reencaminhado são ambos cortados do fim dos journals pode rodar de novo; passe os dois heads guardados para detectar)",
    ],
    observe_note: "Um recibo observe registra uma decisão que NÃO foi aplicada.",
    verify_error: "o verify não pôde rodar",
    warn_allow_all: (rules, n) => `Suas regras incluem uma que permite tudo (${rules}): qualquer ação sem regra de bloqueio ou aprovação passa sem controle.`,
    note_allow_all: (rules) => `A política tem uma regra que permite tudo (${rules}). Ainda não há recibos em modo enforce.`,
    policy_error: "Não foi possível ler a política",
    load_error: "Não foi possível carregar /api/state",
    unreadable: "Linha ilegível",
  },
};

const VIEWS = ["home", "live", "chain", "sessions", "info"];
const INFO_TABS = ["approvals", "policy", "integrity", "stats"];
const LIVE_KEY = "praetore-mcp-dashboard-live";
const LANG_KEY = "praetore-mcp-dashboard-lang";
const POLL_MS = 3000;

let lang = "es";
let view = "home";
let infoTab = "approvals";
let state = null;
let selected = null; // the receipt shown in the drawer
const PAGE = 100;
let pageOffset = 0;
let reloadQueued = false;
let searchTimer = null;
let drawerTab = "summary";
let decisionFilter = "";
let fingerprint = null;
let knownIds = null;
let knownPending = null;
let knownReports = null;
let focusSession = null; // the session named by #/sessions/<id>
const freshIds = new Set();
let loading = false;
let live = true;
let lastLoadedAt = null;

// ---------- helpers ----------

function t(key, ...args) {
  const value = (I18N[lang] && I18N[lang][key]) ?? I18N.es[key] ?? key;
  return typeof value === "function" ? value(...args) : value;
}

// m5, m1: paths and names come from the agent, the server and the file
// system. shown() writes as \u{..} every character praetore_core escapes
// (praetore_core::display::is_invisible, also used for the terminal and
// the PDF in src/shown.rs): control characters (C0 with \r, \n, NUL and
// ESC, DEL, C1), format characters (zero-width, bidi, the byte order mark,
// soft hyphen, tag characters) and every Unicode space other than U+0020.
// The class below is those ranges, from tests-js/fixtures/invisible-ranges.json;
// the tests hold that file equal to praetore_core and this class equal to
// that file, over every code point. A backslash is kept as is: in the page
// it moves nothing, and commands shown for copying keep their $'\x..'
// escapes readable. Every text the page writes goes through here: el()
// text and titles, and clipText and wrapText for the canvases. Dates and
// times the page formats with Intl go through intlText() first, which turns
// the no-break spaces Intl may write (U+00A0, U+202F) into plain spaces.
const INVISIBLE = /[\u0000-\u001f\u007f-\u00a0\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u115f-\u1160\u1680\u17b4-\u17b5\u180b-\u180f\u2000-\u200f\u2028-\u202f\u205f-\u206f\u3000\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\u{110bd}\u{110cd}\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/gu;

function intlText(text) {
  return String(text).replace(/[\u00a0\u202f]/g, " ");
}

function shown(text) {
  return String(text).replace(INVISIBLE, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  // In <pre> the page's own line breaks stay; each line is escaped. Data
  // shown there (canonical JSON, commands, journal lines) has no raw newline.
  const text = tag === "pre"
    ? (value) => String(value).split("\n").map(shown).join("\n")
    : shown;
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "title") node.setAttribute(k, shown(v));
    // The CSP has no 'unsafe-inline' for styles: a style attribute would be
    // dropped, so styles go through the CSSOM.
    else if (k === "style") node.style.cssText = v;
    else if (k === "onclick") node.addEventListener("click", v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : text(child));
  }
  return node;
}

// A clickable row or item that the keyboard reaches (Tab) and opens
// (Enter or Space), like a button.
function activatable(node, open, evidenceId) {
  node.setAttribute("tabindex", "0");
  if (evidenceId) node.setAttribute("data-evidence-id", evidenceId);
  node.addEventListener("keydown", (event) => {
    if (event.target !== node || (event.key !== "Enter" && event.key !== " ")) return;
    event.preventDefault();
    open();
  });
  return node;
}

function storageGet(store, key) {
  try { return store.getItem(key); } catch (_) { return null; }
}

function storageSet(store, key, value) {
  try { store.setItem(key, value); } catch (_) { /* this page only */ }
}

function toolLabel(tool) {
  if (typeof tool !== "string") return "-";
  return (TOOLS[lang] && TOOLS[lang][tool]) || tool;
}

function decisionClass(decision) {
  return decision === "ALLOW" ? "ok" : decision === "DENY" ? "bad" : "warn";
}

// What the proxy did with the call of a DENY receipt: `deny_effect` of
// /api/state, the labels of gate::DenyEffect (a Rust test holds this table
// to that enum). "Blocked" is said only of `blocked`. A DENY with no effect
// (a mode the receipt does not name) is shown as the decision alone.
const DENY_EFFECT = {
  blocked: { cls: "bad", tag: "e_blocked", hud: "l_deny" },
  not_applied: { cls: "warn", tag: "e_not_applied", hud: "l_deny_ran" },
};

function denyEffect(r) {
  return typeof r.deny_effect === "string" && Object.hasOwn(DENY_EFFECT, r.deny_effect) ? DENY_EFFECT[r.deny_effect] : null;
}

// True only for a DENY the proxy did not forward.
function denyBlocked(r) {
  return denyEffect(r) === DENY_EFFECT.blocked;
}

function decisionTag(r) {
  const effect = r.decision === "DENY" ? denyEffect(r) : null;
  if (effect) return el("span", { class: `tag ${effect.cls}` }, t(effect.tag));
  return el("span", { class: `tag ${decisionClass(r.decision)}` }, t(`d_${r.decision}`));
}

function basename(path) {
  if (typeof path !== "string") return "";
  const parts = path.split("/").filter(Boolean);
  return parts.length ? parts[parts.length - 1] : path;
}

// The main object of a call, for a one-line description.
function targetOf(args) {
  if (!args || typeof args !== "object") return { short: "", full: "" };
  if (args.omitted === true) return { short: t("omitted", args.bytes, args.sha256), full: "" };
  if (typeof args.source === "string" && typeof args.destination === "string") {
    return { short: `${basename(args.source)} → ${basename(args.destination)}`, full: `${args.source} → ${args.destination}` };
  }
  if (typeof args.path === "string") return { short: basename(args.path) || args.path, full: args.path };
  if (Array.isArray(args.paths)) {
    return { short: args.paths.map(basename).join(", "), full: args.paths.join(", ") };
  }
  const first = Object.values(args).find((v) => typeof v === "string");
  return { short: first || "", full: first || "" };
}

function argsText(args) {
  if (args === null || args === undefined) return "-";
  if (args && args.omitted === true) return t("omitted", args.bytes, args.sha256);
  return JSON.stringify(args, null, 2);
}

function utcText(iso) {
  if (!iso) return "-";
  return `${iso.slice(0, 19).replace("T", " ")} UTC`;
}

function localText(iso) {
  if (!iso) return "-";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "-";
  return intlText(date.toLocaleString(lang, {
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  }));
}

function relativeText(iso) {
  const date = new Date(iso);
  if (!iso || Number.isNaN(date.getTime())) return "-";
  const seconds = Math.round((date.getTime() - Date.now()) / 1000);
  const rtf = new Intl.RelativeTimeFormat(lang, { numeric: "auto" });
  const abs = Math.abs(seconds);
  if (abs < 45) return intlText(rtf.format(seconds, "second"));
  if (abs < 2700) return intlText(rtf.format(Math.round(seconds / 60), "minute"));
  if (abs < 79200) return intlText(rtf.format(Math.round(seconds / 3600), "hour"));
  return intlText(rtf.format(Math.round(seconds / 86400), "day"));
}

function approvalLabel(value) {
  if (!value) return null;
  if (value === "pending") return { text: t("ap_pending"), cls: "warn" };
  if (value === "expired") return { text: t("ap_expired"), cls: "bad" };
  if (value === "held") return { text: t("ap_held"), cls: "neutral" };
  if (value === "executed once") return { text: t("ap_executed"), cls: "ok" };
  if (value === "enforce would ask") return { text: t("ap_would"), cls: "neutral" };
  // The held receipt of an approved call (approvals::status_by_evidence_at).
  if (value.startsWith("approve") && value.endsWith(", expired unused")) return { text: t("ap_expired_unused"), cls: "bad" };
  if (value.startsWith("approve") && value.endsWith(", executed once")) return { text: t("ap_approved_executed"), cls: "ok" };
  if (value.startsWith("approve")) return { text: t("ap_approve"), cls: "ok" };
  if (value.startsWith("reject")) return { text: t("ap_reject"), cls: "bad" };
  return { text: value, cls: "neutral" };
}

// What decided a receipt, from the signed `decided_by`.
function whyShort(r) {
  const by = r.decided_by;
  if (!by) return r.rule ?? t("default_deny");
  if (by.kind === "rule") return by.rule_id;
  if (by.kind === "unbound_rule") return t("unbound_short", by.rule_id);
  if (by.kind === "default_deny") return t("default_deny");
  if (by.kind === "engine_guard") return by.guard;
  return r.rule ?? "-";
}

function whyBlock(r) {
  const by = r.decided_by;
  const box = el("div", { class: "why" });
  if (!by) {
    box.append(el("p", {}, r.rule ? t("why_rule", r.rule) : t("why_default")), el("p", { class: "muted" }, t("why_legacy")));
    return box;
  }
  if (by.kind === "rule") box.append(el("p", {}, t("why_rule", by.rule_id)));
  else if (by.kind === "unbound_rule") box.append(el("p", {}, t("why_unbound", by.rule_id)));
  else if (by.kind === "default_deny") box.append(el("p", {}, t("why_default")));
  else if (by.kind === "engine_guard") box.append(el("p", {}, t("why_guard", by.guard)));
  const ruleId = by.rule_id;
  const p = state.policy;
  if (ruleId && p.status === "ok") {
    const rule = (Array.isArray(p.rules_detail) ? p.rules_detail : []).find((x) => x.id === ruleId);
    if (r.policy_digest === p.digest && rule) box.append(el("p", { class: "muted" }, t("why_same")), el("p", { class: "mono" }, ruleSentence(rule)));
    else if (r.policy_digest !== p.digest) box.append(el("p", { class: "muted" }, t("why_changed")));
  }
  if (r.reason) box.append(el("p", { class: "mono muted" }, r.reason));
  box.append(el("p", { class: "muted" }, t("why_signed")));
  return box;
}

function copyButton(text) {
  const button = el("button", { type: "button", class: "btn-sm copy" }, t("copy"));
  button.addEventListener("click", async (event) => {
    event.stopPropagation();
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = t("copied");
      setTimeout(() => { button.textContent = t("copy"); }, 1500);
    } catch (_) {
      button.textContent = "×";
    }
  });
  return button;
}

function copyButtonLabeled(text, label) {
  const button = el("button", { type: "button", class: "btn-ok" }, label);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = t("copied");
      setTimeout(() => { button.textContent = label; }, 1800);
    } catch (_) {
      button.textContent = "×";
    }
  });
  return button;
}

function kv(pairs) {
  const box = el("div", { class: "kv" });
  for (const [k, v] of pairs) {
    box.append(el("div", { class: "k" }, k));
    box.append(el("div", { class: "v mono" }, v ?? "-"));
  }
  return box;
}

function toast(text, cls, onClick) {
  const node = el("div", { class: `toast ${cls || ""}` }, text);
  if (onClick) node.addEventListener("click", () => { onClick(); node.remove(); });
  document.getElementById("toasts").append(node);
  setTimeout(() => node.remove(), 6000);
}

function pending() {
  return state && Array.isArray(state.pending) ? state.pending : [];
}


// ---------- shell ----------

function applyStaticText() {
  document.documentElement.lang = lang;
  for (const node of document.querySelectorAll("[data-i18n]")) {
    node.textContent = t(node.getAttribute("data-i18n"));
  }
  document.getElementById("live-label").textContent = t("live");
  document.getElementById("f-text").setAttribute("placeholder", t("search_ph"));
  document.getElementById("f-decision").setAttribute("aria-label", t("f_decision_label"));
  document.getElementById("reload").setAttribute("aria-label", t("a_reload"));
  document.getElementById("drawer-close").setAttribute("aria-label", t("a_close"));
  document.getElementById("lang").setAttribute("aria-label", t("a_lang"));
  document.getElementById("page-title").textContent = t(`nav_${view}`);
  document.getElementById("page-sub").textContent = t(`sub_${view}`);
}

function renderShell() {
  for (const link of document.querySelectorAll("#nav a")) {
    link.classList.toggle("active", link.getAttribute("data-view") === view);
  }
  for (const name of VIEWS) document.getElementById(`view-${name}`).hidden = name !== view;
  if (!state) return;
  const count = pending().length;
  const badge = document.getElementById("nav-badge");
  badge.hidden = count === 0;
  badge.textContent = String(count);
  document.title = count > 0 ? `(${count}) PRÆTORE MCP` : "PRÆTORE MCP";
  const chip = document.getElementById("mode-chip");
  chip.className = "chip ok";
  chip.textContent = t("mode_readonly");
  const v = state.verify;
  const verifyChip = document.getElementById("verify-chip");
  const level = verifyLevel(v);
  verifyChip.className = level === "OK" ? "chip ok" : level === "UNANCHORED" ? "chip warn" : "chip bad";
  verifyChip.textContent = level === "OK" ? t("verify_chip_ok", `${v.verified}/${v.total}`)
    : level === "UNANCHORED" ? t("verify_chip_unanchored")
      : level === "FAIL" ? t("verify_chip_fail", v.failed) : t("verify_chip_err");
  verifyChip.setAttribute("data-assurance", level);
  verifyChip.setAttribute("href", "#/info/integrity");
}

function renderStamp() {
  document.getElementById("updated").textContent =
    lastLoadedAt ? t("updated", relativeText(lastLoadedAt.toISOString())) : "";
}

function go(name) {
  location.hash = `#/${name}`;
}

// ---------- shared drawing ----------
//
// Everything drawn on the canvases is a receipt, a count, a rule id, the
// verify result or the moment the journal was read. Nothing is drawn that
// the journal or verify does not record.

const LIVE_ROWS = 8;
const HOME_ROWS = 8;
const LIVE_MODE_KEY = "praetore-mcp-dashboard-live-mode";
const CHAIN_KEY = "praetore-mcp-dashboard-chain-mode";
const motionQuery = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
let liveMode = "visual";
let chainMode = "visual";

function reducedMotion() {
  return Boolean(motionQuery && motionQuery.matches);
}

function colors() {
  const css = getComputedStyle(document.documentElement);
  const v = (name) => css.getPropertyValue(name).trim();
  return { paper: v("--paper"), sheet: v("--sheet"), ink: v("--ink"), ink2: v("--ink-2"), quiet: v("--quiet"),
    rule: v("--rule"), hud: v("--hud"), hudDim: v("--hud-dim"), wall: v("--wall"), ask: v("--ask"),
    sans: v("--sans"), mono: v("--mono") };
}

function rgba(color, alpha) {
  const hex = color.replace("#", "");
  if (hex.length !== 6) return color;
  const n = parseInt(hex, 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${alpha})`;
}

// Sizes a canvas to its CSS box and the screen's pixel ratio.
function canvasWidth(canvas) {
  return Math.max(300, Math.round(canvas.getBoundingClientRect().width || canvas.parentElement.clientWidth));
}

// Splits `text` into lines no wider than `width`, at spaces (a word wider
// than a line is split). With more than `max` lines the last one ends in
// "…" and `cut` is true.
function wrapText(ctx, raw, width, max) {
  const text = shown(raw);
  const lines = [];
  let line = "";
  for (const word of text.split(" ")) {
    let rest = word;
    while (rest) {
      const next = line ? `${line} ${rest}` : rest;
      if (ctx.measureText(next).width <= width) { line = next; rest = ""; continue; }
      if (line) { lines.push(line); line = ""; continue; }
      let n = rest.length;
      while (n > 1 && ctx.measureText(rest.slice(0, n)).width > width) n -= 1;
      lines.push(rest.slice(0, n));
      rest = rest.slice(n);
    }
  }
  if (line) lines.push(line);
  if (lines.length <= max) return { lines, cut: false };
  const kept = lines.slice(0, max);
  kept[max - 1] = clipText(ctx, `${kept[max - 1]} ${lines[max]}`, width);
  if (!kept[max - 1].endsWith("…")) kept[max - 1] = clipText(ctx, `${kept[max - 1]}…`, width);
  return { lines: kept, cut: true };
}

function fitCanvas(canvas, height) {
  const dpr = window.devicePixelRatio || 1;
  const w = canvasWidth(canvas);
  canvas.style.height = `${height}px`;
  if (canvas.width !== w * dpr || canvas.height !== height * dpr) {
    canvas.width = w * dpr;
    canvas.height = height * dpr;
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, w, h: height };
}

// HUD corner brackets around a box.
function brackets(ctx, x, y, w, h, color, size = 7) {
  ctx.strokeStyle = color;
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (const [cx, cy, dx, dy] of [[x, y, 1, 1], [x + w, y, -1, 1], [x, y + h, 1, -1], [x + w, y + h, -1, -1]]) {
    ctx.moveTo(cx + dx * size, cy);
    ctx.lineTo(cx, cy);
    ctx.lineTo(cx, cy + dy * size);
  }
  ctx.stroke();
}

function clipText(ctx, raw, width) {
  const text = shown(raw);
  if (ctx.measureText(text).width <= width) return text;
  let out = text;
  while (out.length > 1 && ctx.measureText(`${out}…`).width > width) out = out.slice(0, -1);
  return `${out}…`;
}

// The reason a receipt carries for its decision, in a few words.
function wallText(r) {
  const by = r.decided_by;
  if (by && by.kind === "default_deny") return t("l_default_deny");
  if (by && by.kind === "engine_guard") return t("l_guard", by.guard);
  if (by && (by.kind === "rule" || by.kind === "unbound_rule")) return t("l_rule", by.rule_id);
  return r.rule ? t("l_rule", r.rule) : t("l_default_deny");
}

function whenText(r) {
  return `${localText(r.decided_at)} · ${utcText(r.decided_at)}`;
}

// Why verify fails a receipt, as it reported it.
function breakReason(r) {
  if (r.parse_error) return `${t("c_unreadable")}: ${r.parse_error}`;
  if (r.order) return r.order;
  for (const name of ["agent", "attester", "authority"]) {
    const check = r.signatures && r.signatures[name] && r.signatures[name].check;
    if (check && check.error) return check.error;
  }
  for (const check of Object.values(r.checks || {})) if (check.error) return check.error;
  return r.verified ? null : t("st_fail");
}

// The same, except for what ran (receipts::check_ran): that receipt is
// intact and so is the chain.
function chainCut(r) {
  const reason = breakReason(r);
  return reason !== null && reason === r.checks?.execution?.error ? null : reason;
}

// Whether a receipt is a held call that can still be decided, as the
// server labels it (approvals::status_by_evidence_at, which also builds the
// pending list).
function isWaiting(r) {
  return r.decision === "REQUIRE_APPROVAL" && r.approval === "pending";
}

function stat(label, color, value, sub) {
  return el("div", { class: "stat" },
    el("dt", {}, color ? el("i", { style: `background:${color}` }) : null, label),
    el("dd", {}, value, sub ? el("small", {}, sub) : null));
}

// The level of the live verify result (`state.verify`), in the words of
// `verify`'s summary line. `verify.assurance` is served by dashboard.rs
// `live_assurance` (a Rust test holds this table to it). `status: "ok"`
// alone is not a pass: without the level it is UNANCHORED, and a level this
// page does not know is FAIL.
const VERIFY_LEVEL = {
  anchored: "OK",
  unanchored: "UNANCHORED",
  failed: "FAIL",
};

function verifyLevel(v) {
  if (v.status === "error") return "ERROR";
  if (v.status !== "ok") return "FAIL";
  if (v.assurance === undefined || v.assurance === null) return "UNANCHORED";
  return typeof v.assurance === "string" && Object.hasOwn(VERIFY_LEVEL, v.assurance) ? VERIFY_LEVEL[v.assurance] : "FAIL";
}

// ---------- home ----------

function modeText() {
  const s = state.summary;
  const readable = s.total - s.unreadable;
  if (readable === 0) return "-";
  if (s.enforce_receipts === readable) return "enforce";
  if (s.enforce_receipts === 0) return "observe";
  return t("h_mode_mixed", s.enforce_receipts, readable - s.enforce_receipts);
}

// With no receipts, say why: an empty home, or a journal that could not be
// read (then verify carries the error and the counts are not trustworthy).
function noReceiptsText() {
  return state.verify.status === "error" ? t("journal_unreadable_t") : t("h_empty");
}

function renderHome() {
  const root = document.getElementById("view-home");
  root.replaceChildren();
  const s = state.summary;
  const v = state.verify;
  const latest = state.recent.find((r) => !r.parse_error);
  const servers = [...new Set(state.recent.map((r) => r.server).filter((x) => typeof x === "string"))];
  let verifyLine;
  const level = verifyLevel(v);
  if (level === "OK") verifyLine = el("span", { class: "ok-text" }, t("h_verify_ok", v.verified));
  else if (level === "UNANCHORED") verifyLine = el("span", { class: "warn-text" }, t("h_verify_unanchored", v.verified));
  else if (level === "FAIL") verifyLine = el("span", { class: "bad-text mono" }, v.failures[0] || t("verify_chip_fail", v.failed));
  else verifyLine = el("span", { class: "bad-text" }, `${t("h_verify_err")}: `, el("span", { class: "mono" }, String(v.error)));
  const home = el("div", { class: "home" });
  // What waits for a person comes first: it is the only thing here that
  // asks for an action.
  const active = pending();
  if (active.length > 0) {
    const decide = el("section", { class: "home-decide" }, el("h2", { class: "eyebrow" }, t("sec_decide_n", active.length)));
    for (const p of active) decide.append(approvalCard(p));
    home.append(decide);
  }
  home.append(el("dl", { class: "home-numbers" },
    stat(t("h_allow"), "var(--allow)", String(s.allow)),
    stat(t("h_deny"), "var(--deny)", String(s.blocked), s.deny_not_applied > 0 ? t("h_deny_sub", s.deny_not_applied) : null),
    stat(t("h_pending"), "var(--ask)", String(active.length), active.length > 0 ? t("h_pending_sub") : t("decide_none")),
    stat(t("h_verified"), null, Number.isInteger(v.verified) ? String(v.verified) : "-",
      el("a", { href: "#/info/integrity" }, verifyLine))));
  home.append(el("section", { class: "home-recent" },
    el("h2", { class: "eyebrow" }, t("h_recent")),
    s.total === 0 ? el("p", { class: "home-empty" }, noReceiptsText()) : feedList(HOME_ROWS),
    el("p", { class: "home-links" }, el("a", { href: "#/live" }, t("h_to_live")), el("a", { href: "#/chain" }, t("h_to_chain")))));
  home.append(el("dl", { class: "home-ident" },
    el("div", {}, el("dt", {}, t("h_server")), el("dd", {}, servers.length ? servers.join(", ") : "-",
      servers.length ? el("small", { class: "note" }, t("h_server_note")) : null)),
    el("div", {}, el("dt", {}, t("h_mode")), el("dd", {}, modeText())),
    el("div", {}, el("dt", {}, t("h_agent")), el("dd", { class: "mono" }, latest ? latest.signatures.agent.agent_id : "-"))));
  root.append(home);
}

// ---------- live (HUD) ----------
//
// The agent is the line on the left. Each of the newest receipts is an
// object scanned on the right, joined to the agent by a line. ALLOW: the
// scan completes and the line reaches the object in cyan. DENY: a red wall
// rises between the agent and the action, with the receipt's reason on it.
// REQUIRE_APPROVAL: the action waits before the wall in amber; a pending
// one says its notice is not signed. A receipt verify rejects says so,
// with verify's whole reason under its box. A horizontal sweep runs once
// when a read of the journal brings a change: a new receipt, a new verify
// result or a change in the pending calls (see liveKey). A read that
// finds nothing new draws nothing.

const hud = { rows: [], seen: null, frame: 0, readAt: null, geo: null, liveKey: null };

function syncHud() {
  const rows = state.recent.filter((r) => !r.parse_error).slice(0, LIVE_ROWS);
  const now = performance.now();
  const known = new Map(hud.rows.map((row) => [row.r.evidence_id, row]));
  const firstLoad = hud.seen === null;
  let stagger = 0;
  hud.rows = rows.map((r) => {
    const row = known.get(r.evidence_id) || { born: null };
    row.r = r;
    row.pending = isWaiting(r);
    // What verify said about this receipt, as the server sent it.
    row.cut = breakReason(r);
    const fresh = firstLoad ? false : !hud.seen.has(r.evidence_id);
    if (!known.has(r.evidence_id) && fresh && !reducedMotion()) {
      row.born = now + stagger * 220;
      stagger += 1;
    }
    return row;
  });
  hud.seen = new Set(state.recent.map((r) => r.evidence_id));
}

const SCAN_MS = 520;
const OUTCOME_MS = 180;

function drawHud(now) {
  const canvas = document.getElementById("hud");
  const rowH = 62;
  const lineH = 13;
  const top = 46;
  const c = colors();
  const spineX = 28;
  const width = canvasWidth(canvas);
  const wallX = Math.round(width * 0.42);
  const boxX = wallX + 34;
  const boxW = width - boxX - 12;
  // verify's reason for a rejected receipt is written whole under its box,
  // over up to three lines; if it needs more, a note (up to three lines) says
  // where to read the rest. The row grows to hold them.
  const measure = canvas.getContext("2d");
  measure.font = `10px ${c.mono}`;
  for (const row of hud.rows) {
    row.reason = row.cut ? wrapText(measure, `${t("l_unverified")}: ${row.cut}`, boxW - 24, 3) : null;
    row.more = row.reason && row.reason.cut ? wrapText(measure, t("l_reason_more"), boxW - 24, 3).lines : [];
  }
  const tops = [];
  let next = top;
  for (const row of hud.rows) {
    tops.push(next);
    next += rowH + (row.reason ? (row.reason.lines.length + row.more.length) * lineH : 0);
  }
  const height = (hud.rows.length ? next : top + rowH) + 20;
  const { ctx, w, h } = fitCanvas(canvas, height);
  hud.geo = { tops, bottoms: [...tops.slice(1), next] };
  ctx.clearRect(0, 0, w, h);

  // The agent: the line every action leaves from.
  const latest = hud.rows[0] ? hud.rows[0].r : null;
  ctx.strokeStyle = rgba(c.hud, 0.7);
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(spineX, top - 12);
  ctx.lineTo(spineX, h - 12);
  ctx.stroke();
  ctx.fillStyle = c.hud;
  ctx.font = `11px ${c.mono}`;
  ctx.textAlign = "left";
  ctx.fillText(clipText(ctx, latest ? `${t("h_agent").toUpperCase()} ${latest.signatures.agent.agent_id.slice(0, 8)} · ${latest.server ?? "-"}` : t("h_agent").toUpperCase(), w - spineX - 8),
    spineX - 4, 18);
  if (!hud.rows.length) {
    ctx.fillStyle = c.quiet;
    ctx.font = `13px ${c.sans}`;
    ctx.fillText(state.verify.status === "error" ? t("journal_unreadable_t") : t("l_cap_empty"), spineX + 20, top + 26);
  }

  hud.rows.forEach((row, index) => {
    const r = row.r;
    const y = tops[index];
    const mid = y + 21;
    const age = row.born === null ? Infinity : now - row.born;
    if (age < 0) {
      brackets(ctx, boxX, y, boxW, 42, rgba(c.hud, 0.25));
      return;
    }
    const scan = Math.min(1, age / SCAN_MS);
    const outcome = Math.min(1, Math.max(0, (age - SCAN_MS) / OUTCOME_MS));
    const observe = r.mode === "observe";
    const color = r.decision === "ALLOW" ? c.hud : r.decision === "DENY" ? c.wall : c.ask;

    // The object, scanned.
    if (scan < 1) {
      ctx.fillStyle = rgba(c.hud, 0.06);
      ctx.fillRect(boxX, y, boxW * scan, 42);
      ctx.strokeStyle = rgba(c.hud, 0.9);
      ctx.beginPath();
      ctx.moveTo(boxX + boxW * scan, y - 3);
      ctx.lineTo(boxX + boxW * scan, y + 45);
      ctx.stroke();
    }
    brackets(ctx, boxX, y, boxW, 42, rgba(scan < 1 ? c.hud : row.cut ? c.wall : color, scan < 1 ? 0.6 : 0.95));
    ctx.textAlign = "left";
    ctx.fillStyle = c.ink;
    ctx.font = `14px ${c.sans}`;
    ctx.fillText(clipText(ctx, toolLabel(r.tool), boxW * 0.55), boxX + 12, y + 17);
    ctx.fillStyle = c.quiet;
    ctx.font = `10px ${c.mono}`;
    ctx.fillText(clipText(ctx, `${r.server ?? "-"} · ${whenText(r)}`, row.cut ? boxW - 24 - ctx.measureText(`✕ ${t("l_unverified")}`).width - 16 : boxW - 24), boxX + 12, y + 33);
    if (scan >= 1) {
      ctx.textAlign = "right";
      ctx.font = `10px ${c.mono}`;
      ctx.fillStyle = color;
      const label = r.decision === "ALLOW" ? t("l_allow") : r.decision === "DENY" ? t((denyEffect(r) || { hud: "l_deny_only" }).hud) : t("l_ask");
      ctx.fillText(label, boxX + boxW - 10, y + 17);
      if (row.cut) {
        // verify failed for this receipt: say so in the box, and write
        // verify's reason whole under it. If it does not fit in three
        // lines, say where to read the rest.
        ctx.fillStyle = c.wall;
        ctx.fillText(`✕ ${t("l_unverified")}`, boxX + boxW - 10, y + 33);
        ctx.textAlign = "left";
        row.reason.lines.forEach((line, k) => ctx.fillText(line, boxX + 12, y + 42 + lineH * (k + 1)));
        ctx.fillStyle = c.quiet;
        row.more.forEach((line, k) => ctx.fillText(line, boxX + 12, y + 42 + lineH * (row.reason.lines.length + k + 1)));
        ctx.textAlign = "right";
      }
    }

    // The line from the agent, and the wall when there is one.
    const reach = outcome * (r.decision === "ALLOW" ? boxX - spineX : wallX - 6 - spineX);
    if (scan >= 1) {
      ctx.strokeStyle = rgba(r.decision === "ALLOW" ? c.hud : c.hud, 0.75);
      ctx.lineWidth = 1;
      ctx.setLineDash(r.decision === "REQUIRE_APPROVAL" ? [3, 4] : []);
      ctx.beginPath();
      ctx.moveTo(spineX, mid);
      ctx.lineTo(spineX + reach, mid);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = c.hud;
      ctx.beginPath();
      ctx.arc(spineX, mid, 2.5, 0, Math.PI * 2);
      ctx.fill();
    }
    if (outcome > 0 && r.decision !== "ALLOW") {
      const wallH = 40 * outcome;
      if (r.decision === "DENY") {
        // A DENY that was not applied (observe forwarded the call): the
        // wall is only outlined.
        if (!denyBlocked(r)) {
          ctx.strokeStyle = rgba(c.wall, 0.8);
          ctx.setLineDash([3, 3]);
          ctx.strokeRect(wallX - 3, mid - wallH / 2, 6, wallH);
          ctx.setLineDash([]);
        } else {
          ctx.fillStyle = rgba(c.wall, 0.9);
          ctx.fillRect(wallX - 3, mid - wallH / 2, 6, wallH);
        }
      } else {
        ctx.strokeStyle = rgba(c.ask, 0.7);
        ctx.setLineDash([2, 3]);
        ctx.beginPath();
        ctx.moveTo(wallX, mid - wallH / 2);
        ctx.lineTo(wallX, mid + wallH / 2);
        ctx.stroke();
        ctx.setLineDash([]);
      }
      if (outcome >= 1) {
        ctx.textAlign = "right";
        ctx.font = `10px ${c.mono}`;
        ctx.fillStyle = r.decision === "DENY" ? c.wall : c.ask;
        const room = wallX - spineX - 30;
        let text = r.decision === "DENY" ? wallText(r) : row.pending ? t("l_pending") : (approvalLabel(r.approval) || { text: wallText(r) }).text;
        // First, so that clipping the line never cuts it. Not on a DENY
        // observe did apply (a call the policy does not classify).
        if (observe && r.deny_effect !== "blocked") text = `${t("l_observe")} · ${text}`;
        ctx.fillText(clipText(ctx, text, room), wallX - 12, mid - 6);
      }
    }
  });

  // The sweep: once after a read that changed something (hud.readAt is
  // set in load() only then).
  if (hud.readAt !== null && !reducedMotion()) {
    const p = (now - hud.readAt) / 900;
    if (p >= 0 && p < 1) {
      const y = p * h;
      const sweep = ctx.createLinearGradient(0, y - 30, 0, y);
      sweep.addColorStop(0, rgba(c.hud, 0));
      sweep.addColorStop(1, rgba(c.hud, 0.08));
      ctx.fillStyle = sweep;
      ctx.fillRect(0, y - 30, w, 30);
      ctx.fillStyle = rgba(c.hud, 0.35);
      ctx.fillRect(0, y, w, 1);
    }
  }
}

function liveKey(s) {
  const v = s.verify || {};
  return JSON.stringify([s.summary.total, s.recent.length ? s.recent[0].evidence_id : null,
    v.status, v.failed ?? null, v.head ?? null, v.error ?? null,
    (Array.isArray(s.pending) ? s.pending : []).map((p) => p.approval_id)]);
}

function hudBusy(now) {
  if (hud.readAt !== null && now - hud.readAt < 900) return true;
  return hud.rows.some((row) => row.born !== null && now - row.born < SCAN_MS + OUTCOME_MS);
}

function hudLoop() {
  hud.frame = 0;
  if (!state || view !== "live" || liveMode !== "visual") return;
  const now = performance.now();
  drawHud(now);
  // Frames only while something moves; a still page costs nothing.
  if (!reducedMotion() && !document.hidden && hudBusy(now)) hud.frame = requestAnimationFrame(hudLoop);
}

function startHud() {
  if (hud.frame) cancelAnimationFrame(hud.frame);
  hud.frame = 0;
  // With reduced motion the still picture is drawn at once: no frames.
  if (reducedMotion()) hudLoop();
  else hud.frame = requestAnimationFrame(hudLoop);
}

function hudTime(r) {
  const { at, note } = rowTime(r);
  return el("time", {}, localText(at), el("small", {}, utcText(at)), note ? el("small", { class: "muted" }, note) : null);
}

// The newest readable receipts as rows of text, at most `limit` of them.
function feedList(limit) {
  const list = el("ul", { class: "feed" });
  for (const r of state.recent) {
    if (r.parse_error) continue;
    if (list.children.length >= limit) break;
    const target = targetOf(r.arguments);
    const waiting = isWaiting(r);
    const cut = breakReason(r);
    const outcome = r.decision === "REQUIRE_APPROVAL" ? approvalLabel(r.approval) : null;
    const cls = outcome ? outcome.cls : decisionClass(r.decision);
    list.append(activatable(el("li", { class: freshIds.has(r.evidence_id) ? "fresh" : "", onclick: () => openDrawer(r) },
      el("span", { class: `avatar ${cls}` }),
      el("div", { class: "what" },
        el("strong", {}, toolLabel(r.tool)),
        el("div", { class: "target", title: target.full }, `${r.server ?? "-"} · ${target.short}`),
        el("div", { class: "why-line mono" }, r.decision === "ALLOW" ? "" : wallText(r)),
        waiting ? el("div", { class: "unsigned" }, t("l_pending")) : null,
        cut ? el("div", { class: "bad-text mono" }, `✕ ${t("l_unverified")}: ${cut}`) : null),
      outcome ? el("span", { class: `tag ${outcome.cls}` }, outcome.text) : decisionTag(r),
      hudTime(r)), () => openDrawer(r), r.evidence_id));
  }
  if (!list.children.length) list.append(el("li", { class: "muted" }, t("empty_recent")));
  return list;
}

function liveCaption() {
  const quarter = Date.now() - 15 * 60 * 1000;
  const recent = state.recent.filter((r) => r.decided_at && new Date(r.decided_at).getTime() >= quarter).length;
  if (!state.summary.total) return t("l_cap_empty");
  if (recent > 0) return t("l_cap_live", recent >= state.recent.length && state.summary.total > state.recent.length ? `${recent}+` : recent);
  return t("l_cap_quiet", relativeText(state.recent[0] && state.recent[0].decided_at));
}

// The 15-minute count above reads up to the 40 newest receipts; the
// drawing shows the 8 newest and the list the 40 newest. This says how
// many rows are on screen and from when, so the two can be compared.
function shownText() {
  const shown = liveMode === "list" ? state.recent.filter((r) => !r.parse_error) : hud.rows.map((row) => row.r);
  if (!shown.length) return "";
  const oldest = shown[shown.length - 1].decided_at;
  return t("l_cap_rows", shown.length, oldest ? localText(oldest) : "-");
}

function renderLive() {
  syncHud();
  document.getElementById("live-caption").textContent = [liveCaption(), shownText()].filter(Boolean).join(" ");
  for (const [id, mode] of [["live-visual", "visual"], ["live-list", "list"]]) {
    const button = document.getElementById(id);
    button.classList.toggle("on", liveMode === mode);
    button.setAttribute("aria-pressed", liveMode === mode ? "true" : "false");
  }
  const canvas = document.getElementById("hud");
  const list = document.getElementById("hud-list");
  canvas.hidden = liveMode !== "visual";
  list.hidden = liveMode !== "list";
  canvas.setAttribute("aria-label", t("l_label", hud.rows.length, state.summary.total));
  if (liveMode === "list") list.replaceChildren(feedList(Infinity));
  else startHud();
  const more = document.getElementById("live-more");
  const older = state.summary.total - hud.rows.length;
  more.replaceChildren(older > 0 && liveMode === "visual" ? el("a", { href: "#/chain" }, t("l_more", older)) : "");
}

// ---------- chain (flow diagram) ----------
//
// The receipts of the current page, newest at the top, each a node on the
// spine in seq order, joined by its hash link (`prev`). The branch shows
// the decision in the same colors. Where verify failed for a receipt, the
// spine is cut above that node and says why. Older pages are one grouped
// node at the bottom; only the rows in view are drawn.

const CHAIN_ROW = 64;
const CHAIN_VIEW = 620;
const chain = { rows: [], hasNewer: 0, hasOlder: 0, frame: 0 };

function syncChain() {
  const page = state.page;
  chain.rows = page.receipts;
  chain.hasNewer = page.offset;
  chain.hasOlder = Math.max(0, page.matching - page.offset - page.receipts.length);
  chain.filtered = Object.values(page.filters).some((x) => x !== null && x !== undefined && x !== "");
}

// The entries of the chain as drawn: optional "newer" node, receipts,
// optional "older" node.
function chainEntries() {
  const entries = [];
  if (chain.hasNewer) entries.push({ kind: "newer", count: chain.hasNewer });
  for (const r of chain.rows) entries.push({ kind: "receipt", r });
  if (chain.hasOlder) entries.push({ kind: "older", count: chain.hasOlder });
  return entries;
}

function drawChain() {
  const scroll = document.getElementById("chain-scroll");
  const canvas = document.getElementById("chain");
  const entries = chainEntries();
  const total = entries.length * CHAIN_ROW + 24;
  const height = Math.min(CHAIN_VIEW, Math.max(140, total));
  // The canvas stays in place (sticky); the spacer gives the scroll range.
  document.getElementById("chain-spacer").style.height = `${Math.max(0, total - height)}px`;
  scroll.style.height = `${height}px`;
  const { ctx, w, h } = fitCanvas(canvas, height);
  const c = colors();
  const offset = scroll.scrollTop;
  ctx.clearRect(0, 0, w, h);
  const spineX = 40;
  const branchX = 92;
  const textX = 116;
  const first = Math.max(0, Math.floor((offset - 12) / CHAIN_ROW) - 1);
  const last = Math.min(entries.length - 1, Math.ceil((offset + h) / CHAIN_ROW));
  if (!entries.length) {
    ctx.fillStyle = c.quiet;
    ctx.font = `13px ${c.sans}`;
    ctx.textAlign = "left";
    ctx.fillText(state.summary.total ? t("empty_filter_t") : noReceiptsText(), spineX, 40);
    return;
  }
  for (let i = first; i <= last; i += 1) {
    const entry = entries[i];
    const y = 12 + i * CHAIN_ROW - offset + 22;
    const next = entries[i + 1];

    // The link down to the next (older) entry.
    if (next) {
      const y2 = y + CHAIN_ROW;
      const cut = entry.kind === "receipt" ? chainCut(entry.r) : null;
      const consecutive = entry.kind === "receipt" && next.kind === "receipt" && entry.r.seq !== null && next.r.seq !== null &&
        entry.r.seq === next.r.seq + 1;
      if (cut) {
        // Cut: the spine stops above and below a gap, with the reason.
        ctx.strokeStyle = rgba(c.wall, 0.9);
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(spineX, y + 9);
        ctx.lineTo(spineX, y + 22);
        ctx.moveTo(spineX - 6, y + 22);
        ctx.lineTo(spineX + 6, y + 18);
        ctx.moveTo(spineX - 6, y + 30);
        ctx.lineTo(spineX + 6, y + 26);
        ctx.moveTo(spineX, y + 30);
        ctx.lineTo(spineX, y2 - 9);
        ctx.stroke();
      } else {
        ctx.strokeStyle = rgba(c.hud, consecutive ? 0.7 : 0.35);
        ctx.setLineDash(consecutive ? [] : [2, 4]);
        ctx.beginPath();
        ctx.moveTo(spineX, y + 9);
        ctx.lineTo(spineX, y2 - 9);
        ctx.stroke();
        ctx.setLineDash([]);
      }
      if (entry.kind === "receipt" && next.kind === "receipt" && !cut) {
        ctx.font = `9px ${c.mono}`;
        ctx.fillStyle = rgba(c.hud, 0.6);
        ctx.textAlign = "left";
        const gap = entry.r.seq !== null && next.r.seq !== null ? entry.r.seq - next.r.seq - 1 : 0;
        const linkText = consecutive && entry.r.prev ? `prev ${entry.r.prev.slice(0, 12)}…` : gap > 0 && chain.filtered ? t("c_gap", gap) : "";
        ctx.fillText(linkText, spineX + 8, y + CHAIN_ROW / 2 + 4);
      }
    }

    if (entry.kind !== "receipt") {
      // Grouped pages: stacked rings.
      for (let k = 2; k >= 0; k -= 1) {
        ctx.strokeStyle = rgba(c.hud, 0.25 + 0.2 * (2 - k));
        ctx.beginPath();
        ctx.arc(spineX, y + k * 3 * (entry.kind === "older" ? 1 : -1), 7, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.fillStyle = c.hud;
      ctx.font = `12px ${c.sans}`;
      ctx.textAlign = "left";
      ctx.fillText(entry.kind === "older" ? t("c_older", entry.count) : t("c_newer", entry.count), textX, y + 4);
      continue;
    }

    const r = entry.r;
    if (r.parse_error) {
      ctx.strokeStyle = c.wall;
      ctx.strokeRect(spineX - 6, y - 6, 12, 12);
      ctx.fillStyle = c.wall;
      ctx.font = `11px ${c.mono}`;
      ctx.textAlign = "left";
      ctx.fillText(clipText(ctx, `${t("c_unreadable")} · ${r.location.file}:${r.location.line}`, w - textX - 10), textX, y - 2);
      ctx.fillStyle = c.quiet;
      ctx.fillText(clipText(ctx, r.parse_error, w - textX - 10), textX, y + 14);
      continue;
    }
    const color = r.decision === "ALLOW" ? c.hud : r.decision === "DENY" ? c.wall : c.ask;
    const pending = isWaiting(r);
    // Node and branch.
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(spineX, y, 5, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = rgba(color, 0.8);
    ctx.setLineDash(r.decision === "REQUIRE_APPROVAL" ? [2, 3] : []);
    ctx.beginPath();
    ctx.moveTo(spineX + 5, y);
    ctx.lineTo(branchX, y);
    ctx.stroke();
    ctx.setLineDash([]);
    if (r.decision === "DENY") {
      if (!denyBlocked(r)) {
        ctx.strokeStyle = c.wall;
        ctx.strokeRect(branchX, y - 9, 4, 18);
      } else {
        ctx.fillStyle = c.wall;
        ctx.fillRect(branchX, y - 9, 4, 18);
      }
    } else {
      ctx.beginPath();
      ctx.arc(branchX + 2, y, 2.5, 0, Math.PI * 2);
      ctx.fill();
    }
    // Text: what, when, why, verify.
    ctx.textAlign = "left";
    ctx.font = `10px ${c.mono}`;
    ctx.fillStyle = c.quiet;
    ctx.fillText(r.seq === null || r.seq === undefined ? "-" : `seq ${r.seq}`, textX, y - 9);
    ctx.font = `14px ${c.sans}`;
    ctx.fillStyle = c.ink;
    const right = w - 12;
    ctx.fillText(clipText(ctx, `${toolLabel(r.tool)} · ${r.server ?? "-"}`, (right - textX) * 0.5), textX, y + 7);
    ctx.font = `10px ${c.mono}`;
    ctx.fillStyle = c.quiet;
    ctx.fillText(clipText(ctx, whenText(r), (right - textX) * 0.5), textX, y + 22);
    ctx.textAlign = "right";
    ctx.fillStyle = color;
    const cut = breakReason(r);
    // On a pending row the mark is the receipt's: the notice is not signed.
    const mark = `${pending ? `${t("c_receipt")} ` : ""}${cut ? "✕" : "✓"}`;
    ctx.font = `12px ${c.mono}`;
    const markW = ctx.measureText(mark).width;
    ctx.fillStyle = cut ? c.wall : c.ok;
    ctx.fillText(mark, right, y + 7);
    ctx.font = `10px ${c.mono}`;
    ctx.fillStyle = color;
    const why = r.decision === "ALLOW" ? wallText(r) : pending ? t("l_pending") : wallText(r);
    ctx.fillText(clipText(ctx, why, (right - textX) * 0.42), right - markW - 10, y + 7);
    if (cut) {
      ctx.font = `10px ${c.mono}`;
      ctx.fillStyle = c.wall;
      ctx.fillText(clipText(ctx, `${t(chainCut(r) ? "c_cut" : "l_unverified")}: ${cut}`, (right - textX) * 0.5), right, y + 22);
    }
  }
}

function chainHit(event) {
  const scroll = document.getElementById("chain-scroll");
  const rect = event.target.getBoundingClientRect();
  const y = event.clientY - rect.top + scroll.scrollTop;
  const index = Math.floor((y - 12) / CHAIN_ROW);
  return chainEntries()[index] || null;
}

function renderChain() {
  syncChain();
  const page = state.page;
  document.getElementById("chain-caption").textContent = t("c_cap", page.receipts.length, page.matching);
  for (const [id, mode] of [["chain-visual", "visual"], ["chain-list", "list"]]) {
    const button = document.getElementById(id);
    button.classList.toggle("on", chainMode === mode);
    button.setAttribute("aria-pressed", chainMode === mode ? "true" : "false");
  }
  document.getElementById("chain-scroll").hidden = chainMode !== "visual";
  document.getElementById("chain-table").hidden = chainMode !== "list";
  document.getElementById("chain").setAttribute("aria-label", t("c_label", page.receipts.length, page.matching));
  renderTable();
  if (chainMode === "visual" && view === "chain") drawChain();
}

function setLiveMode(mode) {
  liveMode = mode;
  storageSet(localStorage, LIVE_MODE_KEY, mode);
  if (state) renderLive();
}

function setChainMode(mode) {
  chainMode = mode;
  storageSet(localStorage, CHAIN_KEY, mode);
  if (state) renderChain();
}

// ---------- approvals ----------

// ---------- stats ----------

function renderStats() {
  const root = document.getElementById("info-stats");
  root.replaceChildren();
  const s = state.summary;
  const pct = (n) => (s.total ? Math.round((n / s.total) * 100) : 0);
  root.append(el("div", { class: "grid kpis" },
    kpi(t("k_total"), s.total, t("k_total_foot", s.enforce_receipts), "var(--ink)", 100),
    kpi(t("k_allow"), s.allow, t("pct", pct(s.allow)), "var(--bar-allow)", pct(s.allow)),
    kpi(t("k_deny"), s.deny, t("pct", pct(s.deny)), "var(--bar-deny)", pct(s.deny)),
    kpi(t("k_ask"), s.require_approval, t("pct", pct(s.require_approval)), "var(--bar-ask)", pct(s.require_approval))));
  const grid = el("div", { class: "grid two section-gap" });
  grid.append(chartCard());
  grid.append(toolsCard());
  root.append(grid);
}

function heroCard(cls, icon, title, text, linkText, target = "info/integrity") {
  return el("div", { class: `card hero ${cls}` },
    el("div", { class: "hero-icon" }, icon),
    el("div", { class: "hero-text" }, el("h2", {}, title), el("p", {}, text)),
    linkText ? el("button", { type: "button", class: "hero-cta", onclick: () => go(target) }, linkText) : null);
}

function kpi(label, value, foot, color, percent) {
  return el("div", { class: "card kpi" },
    el("div", { class: "label" }, el("span", { class: "dot", style: `background:${color}` }), label),
    el("div", { class: "value" }, String(value)),
    el("div", { class: "foot" }, foot),
    el("div", { class: "meter" }, el("span", { style: `width:${percent}%;background:${color}` })));
}

function chartCard() {
  // 15-minute UTC buckets from the server, regrouped by local hour or day.
  const counts = state.activity.buckets;
  const now = new Date();
  const newest = state.recent.length && state.recent[0].decided_at ? new Date(state.recent[0].decided_at) : now;
  const hourly = now.getTime() - newest.getTime() < 24 * 3600 * 1000;
  const buckets = [];
  if (hourly) {
    const end = new Date(now); end.setMinutes(0, 0, 0);
    for (let i = 23; i >= 0; i -= 1) {
      const start = new Date(end.getTime() - i * 3600 * 1000);
      buckets.push({ start, end: new Date(start.getTime() + 3600 * 1000),
        label: intlText(start.toLocaleTimeString(lang, { hour: "2-digit", minute: "2-digit" })) });
    }
  } else {
    const end = new Date(now); end.setHours(0, 0, 0, 0);
    for (let i = 13; i >= 0; i -= 1) {
      const start = new Date(end); start.setDate(end.getDate() - i);
      const stop = new Date(start); stop.setDate(start.getDate() + 1);
      buckets.push({ start, end: stop, label: intlText(start.toLocaleDateString(lang, { day: "2-digit", month: "short" })) });
    }
  }
  for (const b of buckets) { b.ALLOW = 0; b.DENY = 0; b.REQUIRE_APPROVAL = 0; }
  for (const c of counts) {
    const time = c.start * 1000;
    const b = buckets.find((x) => time >= x.start.getTime() && time < x.end.getTime());
    if (!b) continue;
    for (const key of ["ALLOW", "DENY", "REQUIRE_APPROVAL"]) b[key] += c[key];
  }
  const max = Math.max(1, ...buckets.map((b) => b.ALLOW + b.DENY + b.REQUIRE_APPROVAL));
  const chart = el("div", { class: "chart" });
  const fills = { ALLOW: "var(--bar-allow)", DENY: "var(--bar-deny)", REQUIRE_APPROVAL: "var(--bar-ask)" };
  for (const b of buckets) {
    const total = b.ALLOW + b.DENY + b.REQUIRE_APPROVAL;
    const col = el("div", { class: "col",
      title: `${b.label} · ${t("d_ALLOW")} ${b.ALLOW} · ${t("d_DENY")} ${b.DENY} · ${t("d_REQUIRE_APPROVAL")} ${b.REQUIRE_APPROVAL}` });
    for (const key of ["ALLOW", "REQUIRE_APPROVAL", "DENY"]) {
      if (b[key] > 0) col.append(el("div", { class: "seg", style: `height:${(b[key] / max) * 100}%;background:${fills[key]}` }));
    }
    if (total === 0) col.append(el("div", { class: "seg", style: "height:2px;background:var(--rule)" }));
    chart.append(col);
  }
  const mid = buckets[Math.floor(buckets.length / 2)];
  return el("div", { class: "card" },
    el("div", { class: "card-head" }, el("h2", {}, t("chart_title")),
      el("div", { class: "legend" },
        el("span", {}, el("i", { style: "background:var(--bar-allow)" }), t("d_ALLOW")),
        el("span", {}, el("i", { style: "background:var(--bar-deny)" }), t("d_DENY")),
        el("span", {}, el("i", { style: "background:var(--bar-ask)" }), t("d_REQUIRE_APPROVAL")))),
    el("p", { class: "card-sub" }, hourly ? t("chart_hours") : t("chart_days")),
    chart,
    el("div", { class: "chart-axis" },
      el("span", {}, buckets[0].label), el("span", {}, mid.label), el("span", {}, buckets[buckets.length - 1].label)));
}

function toolsCard() {
  const top = state.tools.slice(0, 6).map((x) => [x.tool, x.count]);
  const max = Math.max(1, ...top.map(([, n]) => n));
  const bars = el("div", { class: "bars" });
  for (const [tool, n] of top) {
    bars.append(el("div", { class: "row" },
      el("span", { title: tool }, toolLabel(tool)), el("span", { class: "muted" }, String(n)),
      el("div", { class: "track" }, el("span", { style: `width:${(n / max) * 100}%` }))));
  }
  if (top.length === 0) bars.append(el("p", { class: "muted" }, t("empty_recent")));
  return el("div", { class: "card" }, el("h2", {}, t("tools_title")), el("p", { class: "card-sub" }, t("tools_sub")), bars);
}

function renderApprovalsInfo() {
  const root = document.getElementById("info-approvals");
  root.replaceChildren();
  if (state.pending && !Array.isArray(state.pending)) {
    root.append(el("p", { class: "alert bad" }, String(state.pending.error)));
  }
  root.append(historyCard());
}

function approvalCard(p) {
  const receipt = p.receipt;
  const start = receipt ? new Date(receipt.decided_at).getTime() : NaN;
  const expires = new Date(p.expires_at).getTime();
  const left = Math.floor((expires - Date.now()) / 1000);
  const expired = !Number.isNaN(left) && left <= 0;
  let args = null;
  try { args = JSON.parse(p.arguments_canonical); } catch (_) { args = null; }
  const target = targetOf(args);
  const total = Number.isNaN(start) ? 600 : Math.max(1, (expires - start) / 1000);

  const card = el("div", { class: expired ? "card approval expired" : "card approval" });
  card.append(el("div", { class: "approval-head" },
    el("div", {},
      el("p", { class: "approval-title" },
        `${t("agent_wants")} ${toolLabel(p.tool).toLowerCase()}`, target.short ? `: ${target.short}` : "",
        el("small", {}, `${t("on_server", p.server)} · ${p.tool}`))),
    el("span", { class: expired ? "tag bad" : "tag warn countdown", "data-expires": p.expires_at },
      expired ? t("expired") : t("expires_in", Math.floor(left / 60), left % 60))));
  if (p.signed === false) {
    card.append(el("p", { class: "unsigned" }, el("span", { class: "tag neutral" }, t("unsigned_tag")), ` ${t("unsigned_note")}`));
  }
  card.append(el("p", { class: "muted expires-at" }, t("expires_at_text", localText(p.expires_at), utcText(p.expires_at))));
  card.append(el("div", { class: "countdown-bar" },
    el("span", { class: "countdown-fill", "data-expires": p.expires_at, "data-total": String(total),
      style: `width:${Math.max(0, Math.min(100, (left / total) * 100))}%` })));

  if (p.error) {
    card.append(el("p", { class: "alert bad mono" }, p.error));
    return card;
  }
  card.append(el("div", { class: "label-sm" }, t("exact_args")));
  card.append(el("div", { class: "code-box" }, el("pre", {}, p.arguments_canonical)));
  card.append(el("p", { class: "muted" }, t("exact_args_hint")));

  // The commands come from the server (absolute binary path and --dir,
  // as POSIX shell words): the page shows and copies them unchanged.
  const commands = p.commands && typeof p.commands.approve === "string" ? p.commands : null;
  if (!expired && commands) {
    card.append(el("div", { class: "label-sm" }, t("cli_hint")));
    card.append(el("div", { class: "code-box" }, el("pre", {}, `${commands.approve}\n${commands.reject}`)));
  }
  const actions = el("div", { class: "actions" });
  if (!expired && commands) {
    actions.append(copyButtonLabeled(commands.approve, t("copy_approve")));
  }
  if (receipt) {
    actions.append(el("button", { type: "button", onclick: () => openDrawer(receipt) }, t("view_receipt")));
  }
  card.append(actions);
  return card;
}

// The time a row shows. For a held call a person approved or rejected:
// the decided_at of that decision in the approval journal, with a note
// saying so; before a decision, when the call was held (the receipt),
// noted too. Any other call: its receipt, no note.
function rowTime(r) {
  const human = r.approval_decided_at || null;
  const held = r.decision === "REQUIRE_APPROVAL";
  return { at: human || r.decided_at, note: held ? t(human ? "hist_decided" : "hist_held") : null };
}

function historyWhen(r) {
  const { at, note } = rowTime(r);
  return el("td", { class: "cell-when" }, relativeText(at), el("small", {}, localText(at)),
    el("small", {}, utcText(at)), note ? el("small", { class: "muted" }, note) : null);
}

function historyCard() {
  const rows = state.approval_history;
  const card = el("div", { class: "card flush" });
  card.append(el("div", { class: "card-pad" },
    el("h2", {}, t("history")), el("p", { class: "card-sub" }, t("history_sub"))));
  if (rows.length === 0) {
    card.append(el("div", { class: "empty" }, t("history_none")));
    return card;
  }
  const body = el("tbody", {});
  for (const r of rows) {
    const target = targetOf(r.arguments);
    const label = approvalLabel(r.approval);
    body.append(activatable(el("tr", { onclick: () => openDrawer(r) },
      historyWhen(r),
      el("td", { class: "cell-action" }, el("strong", {}, toolLabel(r.tool)),
        el("div", { class: "target", title: target.full }, target.short)),
      el("td", {}, label ? el("span", { class: `tag ${label.cls}` }, label.text) : "-")), () => openDrawer(r), r.evidence_id));
  }
  card.append(el("div", { class: "table-wrap" }, el("table", { class: "data" },
    el("thead", {}, el("tr", {}, el("th", { scope: "col" }, t("c_when")), el("th", { scope: "col" }, t("c_action")),
      el("th", { scope: "col" }, t("f_approval")))),
    body)));
  return card;
}

// ---------- activity ----------

function renderDecisionFilter() {
  const box = document.getElementById("f-decision");
  box.replaceChildren();
  for (const [value, label] of [["", t("all")], ["ALLOW", t("d_ALLOW")], ["DENY", t("d_DENY")], ["REQUIRE_APPROVAL", t("d_REQUIRE_APPROVAL")]]) {
    const button = el("button", { type: "button", class: decisionFilter === value ? "on" : "",
      "aria-pressed": decisionFilter === value ? "true" : "false" }, label);
    button.addEventListener("click", () => { decisionFilter = value; renderDecisionFilter(); filtersChanged(); });
    box.append(button);
  }
}

function renderToolFilter() {
  const select = document.getElementById("f-tool");
  const current = select.value;
  const tools = state.tools.map((x) => x.tool).sort();
  select.replaceChildren(el("option", { value: "" }, t("all_tools")));
  for (const tool of tools) select.append(el("option", { value: tool }, `${toolLabel(tool)} · ${tool}`));
  if (tools.includes(current)) select.value = current;
}

// A datetime-local value (local time, to the minute) as a UTC instant.
// "To" covers the whole minute it names.
function instantOf(value, endOfMinute) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  if (endOfMinute) date.setSeconds(59, 999);
  return date.toISOString();
}

// The filters are applied by the server, over the whole journal.
function stateUrl() {
  const params = new URLSearchParams();
  const tool = document.getElementById("f-tool").value;
  const text = document.getElementById("f-text").value.trim();
  const from = instantOf(document.getElementById("f-from").value, false);
  const to = instantOf(document.getElementById("f-to").value, true);
  if (decisionFilter) params.set("decision", decisionFilter);
  if (tool) params.set("tool", tool);
  if (text) params.set("q", text);
  if (from) params.set("from", from);
  if (to) params.set("to", to);
  params.set("offset", String(pageOffset));
  params.set("limit", String(PAGE));
  return `/api/state?${params}`;
}

function filtersChanged() {
  pageOffset = 0;
  fingerprint = null;
  load();
}

function goPage(offset) {
  pageOffset = Math.max(0, offset);
  fingerprint = null;
  load();
}

function renderTable() {
  const body = document.querySelector("#table tbody");
  body.replaceChildren();
  const page = state.page;
  const rows = page.receipts;
  for (const r of rows) {
    const classes = [];
    if (selected && r.evidence_id && selected.evidence_id === r.evidence_id) classes.push("selected");
    if (freshIds.has(r.evidence_id)) classes.push("fresh");
    const tr = activatable(el("tr", { class: classes.join(" "), onclick: () => openDrawer(r) }), () => openDrawer(r), r.evidence_id);
    if (r.parse_error) {
      tr.append(el("td", { colspan: "6", class: "mono" },
        el("span", { class: "tag bad" }, t("unreadable")), ` ${r.location.file}:${r.location.line}: ${r.parse_error}`));
    } else {
      const target = targetOf(r.arguments);
      const label = approvalLabel(r.approval);
      tr.append(
        el("td", { class: "cell-when" }, relativeText(r.decided_at), el("small", {}, localText(r.decided_at)),
          el("small", {}, utcText(r.decided_at))),
        el("td", { class: "cell-action" }, el("strong", {}, toolLabel(r.tool)),
          el("div", { class: "target mono", title: target.full }, target.full || target.short || "-")),
        el("td", {}, r.server ?? "-"),
        el("td", {}, decisionTag(r), label ? el("div", { class: "muted", style: "font-size:12px;margin-top:4px" }, label.text) : null),
        el("td", { class: "mono" }, whyShort(r)),
        el("td", {}, el("span", { class: `check-icon ${r.verified ? "ok" : "bad"}`, title: r.verified ? t("st_ok") : t("st_fail") },
          r.verified ? "✓" : "✕")));
    }
    body.append(tr);
  }
  document.getElementById("shown").textContent = rows.length
    ? t("shown_range", page.offset + 1, page.offset + rows.length, page.matching)
    : t("shown", 0, page.matching);
  const newer = document.getElementById("page-newer");
  const older = document.getElementById("page-older");
  newer.textContent = t("page_newer");
  older.textContent = t("page_older");
  newer.disabled = page.offset === 0;
  older.disabled = page.offset + rows.length >= page.matching;
  const empty = document.getElementById("table-empty");
  empty.hidden = rows.length > 0;
  const none = state.summary.total === 0;
  if (none && state.verify.status === "error") {
    // Not an empty home: the journal or the pins could not be read.
    empty.replaceChildren(el("strong", {}, t("journal_unreadable_t")), el("p", { class: "mono" }, String(state.verify.error)));
  } else {
    empty.replaceChildren(el("strong", {}, none ? t("empty_home_t") : t("empty_filter_t")),
      el("p", {}, none ? t("empty_home_d") : t("empty_filter_d")));
  }
}

// ---------- drawer ----------

let focusBeforeDrawer = null;
let focusEvidenceId = null;

function openDrawer(r) {
  if (!selected) {
    focusBeforeDrawer = document.activeElement;
    focusEvidenceId = focusBeforeDrawer ? focusBeforeDrawer.getAttribute("data-evidence-id") : null;
  }
  selected = r;
  drawerTab = "summary";
  if (r && r.evidence_id) history.replaceState(null, "", `#e=${encodeURIComponent(r.evidence_id)}`);
  renderDrawer();
  if (view === "chain") renderChain();
  document.getElementById("drawer-close").focus();
}

function closeDrawer() {
  selected = null;
  history.replaceState(null, "", `#/${currentRoute()}`);
  renderDrawer();
  if (view === "chain") renderChain();
  // Back to where the keyboard was: the same element, or the row of the
  // same receipt when the list was drawn again.
  let back = focusBeforeDrawer && document.contains(focusBeforeDrawer) ? focusBeforeDrawer : null;
  if (!back && focusEvidenceId) {
    back = [...document.querySelectorAll("[data-evidence-id]")]
      .find((node) => node.getAttribute("data-evidence-id") === focusEvidenceId && node.offsetParent !== null) || null;
  }
  if (back) back.focus();
  focusBeforeDrawer = null;
  focusEvidenceId = null;
}

function renderDrawer() {
  const drawer = document.getElementById("drawer");
  const scrim = document.getElementById("scrim");
  const r = selected;
  if (!r) {
    drawer.classList.remove("open");
    drawer.setAttribute("aria-hidden", "true");
    drawer.inert = true; // closed: out of the Tab order
    scrim.hidden = true;
    return;
  }
  drawer.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");
  drawer.inert = false;
  scrim.hidden = false;
  const target = targetOf(r.arguments);
  document.getElementById("drawer-title").replaceChildren(
    r.parse_error ? el("span", { class: "tag bad" }, t("unreadable")) : decisionTag(r),
    el("h2", {}, r.parse_error ? t("unreadable") : toolLabel(r.tool)),
    el("div", { class: "target" }, target.full || `${r.location.file}:${r.location.line}`));

  const tabs = document.getElementById("drawer-tabs");
  tabs.replaceChildren();
  const available = r.parse_error ? ["json"] : ["summary", "signatures", "paths", "json"];
  if (!available.includes(drawerTab)) drawerTab = available[0];
  for (const name of available) {
    const button = el("button", { type: "button", class: drawerTab === name ? "on" : "",
      "aria-pressed": drawerTab === name ? "true" : "false" }, t(`tab_${name}`));
    button.addEventListener("click", () => { drawerTab = name; renderDrawer(); });
    tabs.append(button);
  }
  const body = document.getElementById("drawer-body");
  body.replaceChildren();
  if (drawerTab === "summary") drawerSummary(body, r);
  if (drawerTab === "signatures") drawerSignatures(body, r);
  if (drawerTab === "paths") drawerPaths(body, r);
  if (drawerTab === "json") {
    if (!r.parse_error) {
      body.append(kv([
        ["evidence_id", el("span", {}, r.evidence_id, copyButton(r.evidence_id))],
        [t("f_tool"), r.tool],
        [t("f_mode"), r.mode],
        [t("f_utc"), utcText(r.decided_at)],
        [t("f_policy"), r.policy_digest],
        [t("f_location"), `${r.location.file}:${r.location.line}`],
      ]));
      body.append(el("h3", {}, "JSON"));
    }
    body.append(el("pre", { class: "json" }, r.raw !== null && r.raw !== undefined ? JSON.stringify(r.raw, null, 2) : r.raw_text));
  }
}

// The receipt rebuilt field by field, as text: nothing from the journal is
// written as HTML.
function drawerSummary(body, r) {
  const label = approvalLabel(r.approval);
  const cut = breakReason(r);
  const rows = kv([
    [t("f_decision"), decisionTag(r)],
    [t("why"), whyBlock(r)],
    [t("f_server"), r.server],
    [t("f_tool"), toolLabel(r.tool)],
    [t("f_mode"), r.mode ?? "-"],
    [t("f_local"), localText(r.decided_at)],
    [t("f_utc"), utcText(r.decided_at)],
    [t("f_approval"), label ? el("span", { class: `tag ${label.cls}` }, label.text) : "-"],
    [t("f_evidence"), el("span", {}, r.evidence_id, copyButton(r.evidence_id))],
    [t("f_seq"), r.seq === null || r.seq === undefined ? t("unchained") : String(r.seq)],
    [t("f_prev"), r.prev ?? "-"],
    [t("f_verified"), el("span", { class: `tag ${cut ? "bad" : "ok"}` }, cut ? `${t("st_fail")}: ${cut}` : t("st_ok"))],
  ]);
  rows.classList.add("rebuild");
  [...rows.children].forEach((node, index) => { node.style.animationDelay = `${index * 45}ms`; });
  body.append(rows);
  body.append(el("h3", {}, t("args")));
  body.append(el("pre", { class: "json" }, argsText(r.arguments)));
}

function sigBlock(name, keyLines, check) {
  const cls = check.status === "ok" ? "ok" : check.status === "fail" ? "bad" : "neutral";
  return el("div", { class: "sig" },
    el("div", { class: `sig-icon ${cls}` }, cls === "ok" ? "✓" : cls === "bad" ? "✕" : "–"),
    el("div", { class: "sig-name" }, name),
    el("span", { class: `tag ${cls}` }, t(`st_${check.status}`)),
    el("div", { class: "sig-key mono" }, ...keyLines.flatMap((line, i) => (i ? [el("br"), line] : [line]))),
    check.error ? el("div", { class: "sig-key mono", style: "color:var(--bad)" }, check.error) : null);
}

function drawerSignatures(body, r) {
  const s = r.signatures;
  body.append(el("h3", {}, t("sig_title")));
  body.append(sigBlock(t("sig_agent"), [`agent_id ${s.agent.agent_id}`, `subject_key_hash ${s.agent.subject_key_hash ?? "-"}`], s.agent.check));
  body.append(sigBlock(t("sig_attester"), [`attester_key_id ${s.attester.key_id ?? "-"}`], s.attester.check));
  body.append(sigBlock(t("sig_authority"), [`issuer ${s.authority.issuer}`, `issuer_key_id ${s.authority.key_id ?? "-"}`,
    `authority_id ${s.authority.authority_id}`], s.authority.check));
  body.append(el("h3", {}, t("other_checks")));
  const table = el("table", { class: "mini" });
  const tbody = el("tbody", {});
  for (const name of ["shape", "authority_subject", "audience", "mode", "execution"]) {
    const check = r.checks[name] || { status: "not_run", error: null };
    const cls = check.status === "ok" ? "ok" : check.status === "fail" ? "bad" : "neutral";
    tbody.append(el("tr", {}, el("td", {}, t(`chk_${name}`)),
      el("td", {}, el("span", { class: `tag ${cls}` }, t(`st_${check.status}`)), check.error ? ` ${check.error}` : "")));
  }
  table.append(tbody);
  body.append(table);
  body.append(el("h3", {}, t("chain")));
  if (r.seq === null || r.seq === undefined) body.append(el("p", {}, t("unchained")));
  else body.append(kv([["seq", String(r.seq)], ["prev", r.prev]]));
  body.append(el("p", {}, r.order
    ? el("span", { class: "tag bad" }, r.order)
    : el("span", { class: "tag ok" }, t("order_ok"))));
}

function drawerPaths(body, r) {
  body.append(el("p", { class: "muted" }, t("path_desc")));
  if (!r.path_check || typeof r.path_check !== "object") {
    body.append(el("p", { class: "muted" }, t("path_none")));
    return;
  }
  const tbody = el("tbody", {});
  for (const [key, value] of Object.entries(r.path_check)) {
    tbody.append(el("tr", {},
      el("td", { class: "mono" }, key),
      el("td", { class: "mono" }, value.lexical ?? "-"),
      el("td", { class: "mono" }, value.resolved ?? "-"),
      el("td", {}, el("span", { class: `tag ${value.status === "same" ? "ok" : "warn"}` }, value.status ?? "-"))));
  }
  body.append(el("div", { class: "table-wrap" }, el("table", { class: "mini" },
    el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "key"), el("th", { scope: "col" }, t("lexical")),
      el("th", { scope: "col" }, t("resolved")), el("th", { scope: "col" }, t("status")))),
    tbody)));
}

// ---------- policy ----------

function conditionText(c) {
  const key = c.key;
  const value = typeof c.expected === "string" ? c.expected : JSON.stringify(c.expected);
  if (c.operator === "PathPrefix") return t("c_within", key, value);
  if (c.operator === "Exact") return t("c_exact", key, value);
  if (c.operator === "Prefix") return t("c_prefix", key, value);
  return JSON.stringify(c);
}

function ruleSentence(rule) {
  const conditions = rule.parameter_conditions || [];
  const toolCond = conditions.find((c) => c.key === "tool" && c.operator === "Exact");
  const others = conditions.filter((c) => c !== toolCond).map(conditionText);
  for (const c of rule.context_conditions || []) others.push(`context: ${conditionText(c)}`);
  const tool = toolCond ? `${toolLabel(toolCond.expected).toLowerCase()} (${toolCond.expected})` : t("any_tool");
  const server = rule.target ? t("in_server", rule.target) : t("any_server");
  let sentence = `${t(`effect_${rule.effect}`)}: ${tool} ${server}`;
  if (others.length) sentence += `, ${t("when")} ${others.join(` ${t("and")} `)}`;
  return sentence;
}

function effectClass(effect) {
  return effect === "Allow" ? "ok" : effect === "Deny" ? "bad" : "warn";
}

function renderPolicy() {
  const root = document.getElementById("info-policy");
  root.replaceChildren();
  const p = state.policy;
  if (p.status === "ok" && p.allow_all_rules.length > 0) {
    root.append(el("p", { class: "alert bad" }, t("warn_allow_all", p.allow_all_rules.join(", "), state.summary.enforce_receipts)));
  }
  if (p.status !== "ok") {
    root.append(el("p", { class: "alert bad mono" }, `${t("policy_error")}: ${p.error}`));
    return;
  }
  const rules = Array.isArray(p.rules_detail) ? p.rules_detail : [];
  root.append(el("div", { class: "card" },
    el("div", { class: "card-head" },
      el("div", {}, el("h2", {}, `${t("pol_active")}: ${p.id}`), el("p", { class: "card-sub" }, t("pol_meta", p.version, rules.length)))),
    kv([["digest", el("span", {}, p.digest ?? "-", p.digest ? copyButton(p.digest) : null)], ["path", p.path]]),
    el("p", { class: "muted section-gap" }, t("pol_note"))));

  const list = el("div", { class: "card section-gap" });
  for (const rule of rules) {
    const allowAll = p.allow_all_rules.includes(rule.id);
    list.append(el("div", { class: allowAll ? "rule allow-all" : "rule" },
      el("div", { class: "effect" }, el("span", { class: `tag ${effectClass(rule.effect)}` }, t(`effect_${rule.effect}`))),
      el("div", { class: "rule-text" },
        el("p", {}, ruleSentence(rule)),
        el("div", { class: "rule-id mono" }, rule.id, allowAll ? el("span", { class: "tag warn plain", style: "margin-left:8px" }, t("allow_all_tag")) : null))));
  }
  list.append(el("div", { class: "rule" },
    el("div", { class: "effect" }, el("span", { class: "tag bad" }, t("effect_Deny"))),
    el("div", { class: "rule-text" }, el("p", {}, el("strong", {}, t("rule_default_t"))), el("div", { class: "muted" }, t("rule_default_d")))));
  root.append(list);
}

// ---------- integrity ----------

function renderIntegrity() {
  const root = document.getElementById("info-integrity");
  root.replaceChildren();
  const v = state.verify;
  if (v.status === "error") {
    root.append(el("p", { class: "alert bad" }, `${t("verify_error")}: ${v.error}`));
    return;
  }
  const level = verifyLevel(v);
  root.append(heroCard(level === "OK" ? "ok" : level === "UNANCHORED" ? "warn" : "bad", level === "OK" ? "✓" : "!",
    level === "OK" ? t("int_ok") : level === "UNANCHORED" ? t("int_unanchored") : t("int_fail"),
    t("verified_n", v.verified, v.total, v.failed), null));
  if (v.failures.length > 0) {
    const ul = el("ul", { class: "mono" });
    for (const f of v.failures) ul.append(el("li", {}, f));
    root.append(el("div", { class: "card section-gap" }, el("h2", {}, t("failures")), ul));
  }
  const head = el("div", { class: "card section-gap" }, el("h2", {}, t("head")));
  if (v.head) {
    head.append(el("p", { class: "card-sub" }, t("head_text", v.chained, v.head.next_seq, v.unchained)));
    head.append(el("div", { class: "hash" }, el("span", { class: "mono" }, v.head.prev), copyButton(v.head.prev)));
  } else {
    head.append(el("p", { class: "card-sub" }, t("head_none", v.chained, v.unchained)));
  }
  head.append(el("p", { class: "alert warn section-gap" }, t("head_warn")));
  if (v.expected_head) head.append(el("p", { class: "mono" }, t("expected_head", v.expected_head)));
  root.append(head);

  const appr = el("div", { class: "card section-gap" }, el("h2", {}, t("appr_journal")));
  if (v.approval.head) {
    appr.append(el("p", { class: "card-sub" }, t("appr_text", v.approval.decisions, v.approval.executions)));
    appr.append(el("div", { class: "hash" }, el("span", { class: "mono" }, v.approval.head), copyButton(v.approval.head)));
  } else {
    appr.append(el("p", { class: "card-sub" }, t("appr_none")));
  }
  if (v.approval.expected_head) appr.append(el("p", { class: "mono" }, t("expected_approval_head", v.approval.expected_head)));
  root.append(appr);

  root.append(el("div", { class: "card section-gap" }, el("h2", {}, t("home_dir")),
    el("div", { class: "hash" }, el("span", { class: "mono" }, state.home), copyButton(state.home))));
  const list = el("ul", { class: "checklist" });
  for (const item of t("checked_list", v.attester_pin, v.issuer_pins)) list.append(el("li", {}, item));
  root.append(el("div", { class: "card section-gap" }, el("h2", {}, t("checked")), list,
    el("p", { class: "muted section-gap" }, t("observe_note"))));
}

// ---------- sessions ----------
//
// The reports in DIR/reports/, as /api/state lists them. Each report
// written at close is one card; the pairs `praetore-mcp report` wrote later
// are grouped under it, apart. The page only links to /reports/<file>: it
// writes, regenerates and signs nothing.

function reports() {
  return state && state.reports && Array.isArray(state.reports.items) ? state.reports.items : [];
}

function reportHref(name) {
  return `/reports/${encodeURIComponent(name)}`;
}

function bothTimes(iso) {
  return iso ? `${localText(iso)} · ${utcText(iso)}` : "-";
}

// The chip of a report: verify's assurance level (`verify.assurance`, the
// label of `receipts::Assurance`), never "passed" alone. `/api/state`
// already fills the level for a report written before it existed
// (dashboard.rs `header_assurance`); the page applies the same rule again:
// without the level, "failed" is FAIL and anything else is UNANCHORED, never
// OK. Any value the page does not know is FAIL. Only OK is green.
const ASSURANCE_CHIP = {
  OK: { cls: "chip ok", key: "s_verify_ok" },
  UNANCHORED: { cls: "chip warn", key: "s_verify_unanchored" },
  FAIL: { cls: "chip bad", key: "s_verify_fail" },
};

function assuranceOf(verify) {
  if (!verify) return "FAIL";
  if (verify.assurance === undefined || verify.assurance === null) {
    return verify.result === "failed" ? "FAIL" : "UNANCHORED";
  }
  return typeof verify.assurance === "string" && Object.hasOwn(ASSURANCE_CHIP, verify.assurance)
    ? verify.assurance : "FAIL";
}

function verifyChip(header) {
  if (!header) return el("span", { class: "chip bad" }, t("s_no_header"));
  const level = assuranceOf(header.verify);
  const chip = ASSURANCE_CHIP[level];
  return el("span", { class: chip.cls, "data-assurance": level }, t(chip.key));
}

function downloads(entry) {
  const box = el("div", { class: "session-actions" });
  box.append(entry.pdf
    ? el("a", { class: "btn-primary", href: reportHref(entry.pdf.name), download: entry.pdf.name }, t("s_dl_pdf"))
    : el("span", { class: "muted" }, t("s_no_pdf")));
  box.append(entry.json
    ? el("a", { class: "btn-sm", href: reportHref(entry.json.name), download: entry.json.name }, t("s_dl_json"))
    : el("span", { class: "muted" }, t("s_no_json")));
  if (entry.json && entry.json.sha256) {
    box.append(el("span", { class: "session-sha" },
      el("span", { class: "label-sm" }, t("s_sha")), " ",
      el("span", { class: "mono" }, entry.json.sha256), copyButton(entry.json.sha256)));
  }
  return box;
}

// Decisions (one per call) and approval statuses (of the held calls) in two
// rows on fixed columns, every column shown even at 0.
function sessionCounts(summary) {
  const s = summary || {};
  const row = (title, cells) => el("div", { class: "session-counts" },
    el("div", { class: "label-sm" }, title),
    el("div", { class: "session-cells" }, cells.map(([key, value, cls]) =>
      el("div", { class: `session-cell ${cls}` }, el("span", { class: "label-sm" }, t(key)),
        el("strong", { class: "mono" }, String(Number(value) || 0))))));
  return el("div", { class: "session-spectrum" },
    row(t("s_decisions"), [
      ["d_allow", s.allow, "allow"], ["d_deny", s.deny, "deny"], ["d_held", s.held, "ask"],
      ["d_forwarded", s.forwarded_with_approval, ""], ["d_would_ask", s.observe_would_ask, ""],
    ]),
    row(t("s_statuses"), [
      ["a_approved", s.approved, ""], ["a_rejected", s.rejected, "deny"], ["a_pending", s.pending, "ask"],
      ["a_expired", s.expired, ""],
    ]));
}

function sessionCard(item) {
  const h = item.header;
  const card = el("article", { class: `session${item.session_id === focusSession ? " focus" : ""}`,
    id: `session-${item.session_id}`, "data-session-id": item.session_id });
  card.append(el("div", { class: "session-head" },
    el("h2", null, `${t("s_session")} `, el("span", { class: "mono" }, item.session_id)), verifyChip(h)));
  if (!item.json && !item.pdf) card.append(el("p", { class: "muted" }, t("s_original_missing")));
  if (h) {
    card.append(kv([
      [t("s_agent"), h.agent], [t("s_server"), h.server], [t("s_mode"), h.mode],
      [t("s_opened"), bothTimes(h.started_at)], [t("s_closed"), bothTimes(h.ended_at)],
      [t("s_version"), h.praetore_mcp_version],
    ]));
    card.append(sessionCounts(h.summary));
  }
  if (item.json || item.pdf) card.append(downloads(item));
  const regens = Array.isArray(item.regenerations) ? item.regenerations : [];
  if (regens.length) {
    const box = el("div", { class: "session-regens" }, el("h3", { class: "label-sm" }, t("s_regens", regens.length)));
    for (const regen of regens) {
      const written = regen.header ? regen.header.generated_at : null;
      box.append(el("div", { class: "session-regen", "data-regenerated-at": regen.regenerated_at },
        el("div", { class: "session-head" },
          el("span", null, `${t("s_regen_at")}: ${written ? bothTimes(written) : regen.regenerated_at}`),
          verifyChip(regen.header)),
        downloads(regen)));
    }
    card.append(box);
  }
  return card;
}

function renderSessions() {
  const box = document.getElementById("sessions-list");
  const items = reports();
  const error = state && state.reports ? state.reports.error : null;
  box.replaceChildren(
    error ? el("p", { class: "alert bad" }, error) : "",
    el("p", { class: "caption" }, t("s_note")),
    ...(items.length ? items.map(sessionCard)
      : [el("div", { class: "empty" }, el("strong", null, t("s_none_t")), el("p", null, t("s_none_d")))]));
  if (view === "sessions" && focusSession) {
    const node = document.getElementById(`session-${focusSession}`);
    if (node && node.scrollIntoView) node.scrollIntoView({ block: "start" });
  }
}

// A report written at close that was not there on the last refresh: a
// short notice with its download button.
function reportToast(item) {
  const node = el("div", { class: "toast ok report-ready" },
    el("span", null, t("s_ready", item.session_id)), " ",
    item.pdf ? el("a", { href: reportHref(item.pdf.name), download: item.pdf.name }, t("s_dl_pdf")) : "");
  node.addEventListener("click", (event) => {
    if (event.target && event.target.tagName === "A") return;
    location.hash = `#/sessions/${item.session_id}`;
    node.remove();
  });
  document.getElementById("toasts").append(node);
  setTimeout(() => node.remove(), 12000);
}

// ---------- render + load ----------

function renderSubnav() {
  const nav = document.getElementById("subnav");
  nav.replaceChildren();
  for (const tab of INFO_TABS) {
    nav.append(el("a", { href: `#/info/${tab}`, class: tab === infoTab ? "on" : "" }, t(`it_${tab}`)));
    document.getElementById(`info-${tab}`).hidden = tab !== infoTab;
  }
}

function renderAll() {
  applyStaticText();
  renderShell();
  renderStamp();
  renderSubnav();
  if (!state) return;
  renderHome();
  renderLive();
  renderApprovalsInfo();
  renderDecisionFilter();
  renderToolFilter();
  renderChain();
  renderPolicy();
  renderIntegrity();
  renderStats();
  renderSessions();
  renderDrawer();
}

function fingerprintOf(s) {
  return JSON.stringify([
    s.summary, s.verify && s.verify.status, s.verify && s.verify.head, s.verify && s.verify.failed,
    s.verify && s.verify.approval, s.pending, s.policy && s.policy.digest, s.policy && s.policy.status,
    s.page.offset, s.page.matching, s.page.receipts.map((r) => [r.evidence_id, r.approval]),
    s.recent.map((r) => [r.evidence_id, r.approval]),
    s.reports && s.reports.error,
    (s.reports && Array.isArray(s.reports.items) ? s.reports.items : []).map((i) => [i.stem,
      i.json && i.json.sha256, i.pdf && i.pdf.name, (i.regenerations || []).map((r) => r.regenerated_at)]),
  ]);
}

function announce(next) {
  const ids = new Set(next.recent.map((r) => r.evidence_id).filter(Boolean));
  const pendingIds = new Set((Array.isArray(next.pending) ? next.pending : []).map((p) => p.approval_id));
  if (knownIds) {
    for (const id of ids) if (!knownIds.has(id)) freshIds.add(id);
    const added = Math.max(0, next.summary.total - state.summary.total);
    let newPending = 0;
    for (const id of pendingIds) if (!knownPending.has(id)) newPending += 1;
    if (newPending > 0) toast(t("toast_pending"), "warn", () => go("home"));
    else if (added > 0) toast(t("toast_new", added), "", () => go("live"));
  }
  knownIds = ids;
  knownPending = pendingIds;
  const items = next.reports && Array.isArray(next.reports.items) ? next.reports.items : [];
  const closed = items.filter((i) => i.json || i.pdf);
  if (knownReports) {
    for (const item of closed) if (!knownReports.has(item.stem)) reportToast(item);
  }
  knownReports = new Set(closed.map((i) => i.stem));
}

async function load() {
  if (loading) { reloadQueued = true; return; }
  loading = true;
  const error = document.getElementById("load-error");
  try {
    const response = await fetch(stateUrl(), { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const next = await response.json();
    error.hidden = true;
    const firstLoad = state === null;
    announce(next);
    state = next;
    lastLoadedAt = new Date();
    // The sweep runs when a receipt arrives, verify's result changes or the
    // pending calls change; not on a read that found nothing new.
    const key = liveKey(next);
    if (!firstLoad && key !== hud.liveKey) hud.readAt = performance.now();
    hud.liveKey = key;
    if (firstLoad) routeFromHash();
    const print = fingerprintOf(state);
    if (print === fingerprint) {
      renderStamp();
    } else {
      fingerprint = print;
      renderAll();
    }
  } catch (e) {
    error.hidden = false;
    error.textContent = `${t("load_error")}: ${e.message}`;
    if (!state) renderAll();
  } finally {
    loading = false;
    if (reloadQueued) { reloadQueued = false; load(); }
  }
}

// A receipt named by #e=<evidence_id>: from what is loaded, or asked for.
async function openEvidence(id) {
  const loaded = [...state.page.receipts, ...state.recent, ...state.approval_history,
    ...(Array.isArray(state.pending) ? state.pending.map((p) => p.receipt).filter(Boolean) : [])];
  const found = loaded.find((r) => r.evidence_id === id);
  if (found) { openDrawer(found); return; }
  try {
    const response = await fetch(`/api/receipt?${new URLSearchParams({ id })}`, { cache: "no-store" });
    if (response.ok) openDrawer(await response.json());
  } catch (_) { /* the link names no receipt here */ }
}

// #/home, #/live, #/chain, #/info/<tab>; #e=<evidence_id> opens that
// receipt. Older links (#/operation, #/activity, #/info/log...) still land.
const LEGACY = {
  operation: ["home"], overview: ["home"], approvals: ["home"], activity: ["chain"],
  policy: ["info", "policy"], integrity: ["info", "integrity"],
};
function routeFromHash() {
  const hash = location.hash;
  const evidence = hash.match(/^#e=(.+)$/);
  if (evidence) {
    if (state) openEvidence(decodeURIComponent(evidence[1]));
    return;
  }
  const session = hash.match(/^#\/sessions$|^#\/sessions\/([0-9a-f]{8})$/);
  if (session) {
    view = "sessions";
    focusSession = session[1] || null;
    return;
  }
  focusSession = null;
  const match = hash.match(/^#\/([a-z]+)(?:\/([a-z]+))?/);
  let [name, tab] = match ? [match[1], match[2]] : ["home", undefined];
  if (LEGACY[name]) [name, tab] = LEGACY[name];
  if (name === "info" && tab === "log") name = "chain";
  view = VIEWS.includes(name) ? name : "home";
  if (view === "info") infoTab = INFO_TABS.includes(tab) ? tab : "approvals";
}

function currentRoute() {
  if (view === "sessions" && focusSession) return `sessions/${focusSession}`;
  return view === "info" ? `info/${infoTab}` : view;
}

// Ticks the approval countdowns and the "updated" stamp without a reload.
function tick() {
  renderStamp();
  for (const node of document.querySelectorAll(".countdown[data-expires]")) {
    const left = Math.floor((new Date(node.getAttribute("data-expires")).getTime() - Date.now()) / 1000);
    if (Number.isNaN(left)) continue;
    if (left <= 0) { fingerprint = null; if (state) renderHome(); return; }
    node.textContent = t("expires_in", Math.floor(left / 60), left % 60);
  }
  for (const node of document.querySelectorAll(".countdown-fill[data-expires]")) {
    const left = (new Date(node.getAttribute("data-expires")).getTime() - Date.now()) / 1000;
    const total = Number(node.getAttribute("data-total")) || 600;
    node.style.width = `${Math.max(0, Math.min(100, (left / total) * 100))}%`;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const stored = storageGet(localStorage, LANG_KEY);
  const nav = (navigator.language || "es").slice(0, 2);
  lang = I18N[stored] ? stored : I18N[nav] ? nav : "es";
  routeFromHash();
  const select = document.getElementById("lang");
  select.value = lang;
  select.addEventListener("change", () => {
    lang = I18N[select.value] ? select.value : "es";
    storageSet(localStorage, LANG_KEY, lang);
    renderAll();
  });
  window.addEventListener("hashchange", () => {
    if (/^#e=/.test(location.hash)) return;
    routeFromHash();
    selected = null;
    renderAll();
    window.scrollTo(0, 0);
  });
  document.getElementById("reload").addEventListener("click", () => { fingerprint = null; load(); });
  const liveBox = document.getElementById("live");
  live = storageGet(localStorage, LIVE_KEY) !== "off";
  liveBox.checked = live;
  liveBox.addEventListener("change", () => {
    live = liveBox.checked;
    storageSet(localStorage, LIVE_KEY, live ? "on" : "off");
    if (live) load();
  });
  document.getElementById("f-tool").addEventListener("change", filtersChanged);
  document.getElementById("f-from").addEventListener("change", filtersChanged);
  document.getElementById("f-to").addEventListener("change", filtersChanged);
  document.getElementById("f-text").addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(filtersChanged, 250);
  });
  document.getElementById("page-newer").addEventListener("click", () => goPage(pageOffset - PAGE));
  document.getElementById("page-older").addEventListener("click", () => goPage(pageOffset + PAGE));
  document.getElementById("drawer-close").addEventListener("click", closeDrawer);
  liveMode = storageGet(localStorage, LIVE_MODE_KEY) === "list" ? "list" : "visual";
  chainMode = storageGet(localStorage, CHAIN_KEY) === "list" ? "list" : "visual";
  document.getElementById("live-visual").addEventListener("click", () => setLiveMode("visual"));
  document.getElementById("live-list").addEventListener("click", () => setLiveMode("list"));
  document.getElementById("chain-visual").addEventListener("click", () => setChainMode("visual"));
  document.getElementById("chain-list").addEventListener("click", () => setChainMode("list"));
  const hudCanvas = document.getElementById("hud");
  hudCanvas.addEventListener("click", (event) => {
    if (!hud.geo) return;
    const y = event.clientY - hudCanvas.getBoundingClientRect().top;
    const row = hud.rows[hud.geo.tops.findIndex((top, i) => y >= top - 10 && y < hud.geo.bottoms[i] - 10)];
    if (row) openDrawer(row.r);
  });
  const chainCanvas = document.getElementById("chain");
  chainCanvas.addEventListener("click", (event) => {
    const entry = chainHit(event);
    if (!entry) return;
    if (entry.kind === "receipt") openDrawer(entry.r);
    else if (entry.kind === "older") goPage(pageOffset + PAGE);
    else goPage(pageOffset - PAGE);
  });
  document.getElementById("chain-scroll").addEventListener("scroll", () => {
    if (chain.frame) return;
    chain.frame = requestAnimationFrame(() => { chain.frame = 0; if (state && view === "chain") drawChain(); });
  });
  window.addEventListener("resize", () => {
    if (!state) return;
    if (view === "live") startHud();
    if (view === "chain" && chainMode === "visual") drawChain();
  });
  if (motionQuery && motionQuery.addEventListener) motionQuery.addEventListener("change", () => { if (state) renderAll(); });
  document.getElementById("scrim").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") return;
    if (selected !== null) closeDrawer();
  });
  setInterval(() => { if (live && !document.hidden) load(); }, POLL_MS);
  setInterval(tick, 1000);
  document.addEventListener("visibilitychange", () => {
    if (live && !document.hidden) load();
    if (!document.hidden && state && view === "live") startHud();
  });
  applyStaticText();
  renderShell();
  load();
});
