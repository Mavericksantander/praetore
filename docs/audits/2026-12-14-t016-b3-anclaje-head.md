# T-016-B3 · Anclar el head del journal de praetore-mcp (nota de diseño, auditoría 14-dic-2026)

Estado: **nota de auditoría, sin cambio de comportamiento.** Base: `origin/main` `9babd34d`.
Criterio del backlog: "Head firmado o anclado fuera; test de truncado detectado sin un head externo".

## Brecha observada

`receipts::head_anchor_gap_tests::a_journal_truncated_at_the_end_is_detected_without_an_external_head`
(en esta rama) escribe tres recibos con el gate real, borra la última línea y llama a
`verify_journal(&home, None)`. Resultado hoy: `failures=[]`,
`assurance=Unanchored { missing: [--expected-head, --expected-approval-head] }`.
El prefijo que queda es una cadena válida, así que ninguna comprobación que lea solo el home
distingue "termina aquí" de "terminaba más adelante".

## Por qué un head firmado dentro del home no cierra la brecha

Las llaves que firman recibos y aprobaciones (incluida la del attester) son archivos del home
(`store.rs`: `attester.local-dev.key`, `approver.local-dev.key`). Quien puede truncar el journal
puede leer esas llaves. Un archivo `head` firmado y guardado junto al journal se puede volver a
firmar con el head truncado. Lo mismo pasa con un contador de entradas o un "último seq" local.
El propio código lo dice en `receipts::Assurance`: la única referencia que ese proceso no puede
cambiar es un head guardado donde no puede escribir.

Por eso "head firmado" solo sirve si la firma la hace una llave fuera del alcance del escritor
del journal, o si el head firmado se publica fuera.

## Opciones

| Opción | Detecta truncado sin `--expected-head` | Resiste a quien tiene las llaves del home | Costo |
|---|---|---|---|
| A. Head firmado en el home con la llave del attester | sí, contra borrado accidental | **no**: se vuelve a firmar | bajo |
| B. Head firmado por una llave fuera del home (HSM, otro usuario, KMS; SAF-11 paso 1, #73) | sí | sí, si la llave no es accesible | medio; depende de #73 |
| C. Sello externo RFC 3161 / OpenTimestamps (SAF-13) | sí, para el prefijo sellado | sí, si el sellador no colude | medio-alto; decisiones abiertas Q1-Q9 |
| D. Head entregado al auditor (`--expected-head`, hoy) | no por sí solo | sí | ya existe |

La opción A puede servir como detección de corrupción o borrado accidental, pero no cumple el
modelo de amenaza de `Assurance` y no debería presentarse como ancla.

## Propuesta de test de aceptación (cuando se decida)

1. El test rojo de esta rama pasa a verde: truncar al final da `Failed` sin `--expected-head`.
2. Mutante: con la llave del home, reescribir el ancla local al head truncado. Si el test sigue
   verde con ese mutante solo porque el ancla es local, la opción elegida es A y hay que decirlo.
3. Sin ancla disponible o ilegible: fail-closed (no OK).

## Decisión requerida (CTO / fundador)

Elegir B, C o aceptar D como cierre documental. No se implementa nada aquí.
