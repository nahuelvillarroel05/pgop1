# Contextos por referencia y traslado

`context get` y la tecla C de Informes mantienen el contrato estricto `pgop.context-local.v1`. Guardar sigue requiriendo preview, selección explícita, el mismo proyecto, el mismo destino y confirmación. Para comprobar cada selección, usá `context references ID` o Informes → R. Abrir otra vez actualiza la observación. Cada fila acredita el intervalo de su propia lectura.

| Estado de pgop.context-references.v1 | Evidencia |
|---|---|
| CURRENT_VERIFIED | La identidad de destino, los bytes completos de la fuente y el hash de la proyección coinciden. |
| SOURCE_CHANGED_FRAGMENT_VERIFIED | Cambió el hash de la fuente. El mismo archivo físico contiene una sola ocurrencia de los bytes seleccionados. Se entregan coordenadas actuales. |
| FRAGMENT_CHANGED | Se completó la búsqueda exacta y los bytes originales están ausentes. |
| SOURCE_UNAVAILABLE | Falló la apertura nativa, la admisión o el control de contenido. |
| REFERENCE_REVOKED | La revocación de la versión alcanza esta referencia. La fila carece de cuerpo. |
| INSUFFICIENT_EVIDENCE | La sustitución física, una coincidencia repetida, una proyección normalizada sin span, un selector inválido o el presupuesto impiden identificar el fragmento. |

Las filas presentan el descriptor original y, cuando hay evidencia, la captura actual. Los selectores de JSON/CSV normalizados requieren coincidencia del archivo completo. Los rangos de bytes incluyen saltos de línea, con fin exclusivo. La búsqueda de un fragmento importado sin testigo local permite hasta 16 MiB de trabajo de hashing por referencia. Una coincidencia en la posición anterior también se somete a unicidad si cambió la fuente.

## Trasladar una versión

Todos los comandos requieren `--project CARPETA --store-parent CARPETA --allow-local`. Exportá con `context export ID --json`. Guardá el objeto **data.package** en UTF-8 y suministralo por stdin a `context preview-import --json`. Revisá las rutas, identidades y el destino. Repetí la entrada con `context import --confirm DIGEST --json`. Usá el ID `ref-…` de la respuesta en `context references`, `context export` o `context revoke`. `context list-imports` lista las vinculaciones del proyecto. La rama instalada incluye ejemplos reproducibles en el expediente.

El paquete `pgop.context-transfer.v1` transporta descriptores y hashes, la identidad declarada del proyecto y almacén de origen, el linaje de supersesión hasta la versión exportada, hashes de los eventos y revocaciones observadas. Cada reexportación añade el digest del paquete recibido y el de la vinculación local. El paquete omite los cuerpos. El destino comprueba el SHA-256 canónico, el esquema y cada ruta, y crea un diario local separado. Los hashes internos ofrecen consistencia. La autenticidad externa queda sin verificar.

Una copia importada usa la identidad de archivo autorizada en su propia vista previa. Una ruta ausente en ese momento queda sin vincular. Una sustitución requiere una decisión de vinculación nueva. Las revocaciones son lógicas, de versión completa y locales. Una copia desconectada solo conoce las revocaciones recibidas u observadas en su propio destino. La reimportación de un paquete anterior respeta las revocaciones conocidas de ese origen en el mismo diario. El diario publica el evento con un marcador bajo bloqueo nativo. Un objeto sin marcador queda sin autoridad. El truncado deliberado de la cola y la custodia externa mantienen los límites del almacén local.
