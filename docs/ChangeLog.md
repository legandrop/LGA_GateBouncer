# ChangeLog de LGA GateBouncer

v1.03:
- Bump: el bump confirma un salto a la mayor siguiente salvo desde la .90, Supr y las flechas ya no cuentan como "si" en sus preguntas, y en la Mac el wrapper prueba tambien los runtimes propios de cada app. Copia sin cambios de la pieza de la Base.
- [ Bump - Arreglos de la pieza de la Base ]

- Bump: pasa a la pieza canonica de `LGA_Base_QT_C_Py`, la misma de las otras apps con publicacion manual. `tools/bump_version.ps1` y la logica propia de los wrappers se reemplazan por `tools/bump_version.py` y dos wrappers identicos a los de la Base; lo propio de esta app queda en `tools/bump_version.json`. Corre con el Python embebido de `../LGA_FileManagerS3` (la app no depende de Python). `--check` tambien exige la seccion de la version en el WhatsNew, y los flags y preguntas son los mismos en todas las apps. `publicar.ps1` usa `bump_version.bat --check`.
- [ Bump - Pasa al bump canonico de la Base ]

v1.02:
- Una app en modo por destino (reglas por servidor atadas a su firma, como `python.exe`) pedía permiso por cada
  servidor nuevo aunque estuviera dentro de una carpeta de confianza: la carpeta se consultaba sólo si la app no tenía
  ninguna otra regla. Ahora, en `classifyDestination`, un servidor que ninguna regla por destino nombra lo decide la
  carpeta que tenga al exe, con un permiso para esa dirección cuyo dueño es la regla de carpeta. Las reglas que nombran
  el servidor siguen ganando, también si el nombre llega después o la regla se crea después. Esos permisos se
  verifican, guardan, rehacen al cambiar la acción y se retiran con la carpeta, o cuando pasa a decidir otra regla.
- No había forma de respaldar las reglas, pasarlas a otra PC ni limpiar las de programas desinstalados o instaladores
  viejos: el motor no sabía cuándo se usó cada regla. Ahora anota el último intento de conexión por programa (consultas
  DNS, conexiones abiertas cada minuto, bloqueos) en `usage.tsv` y lo da con `USAGE`; `IMPORT` restaura reglas sin
  verificar archivos (protocolo v6). Settings suma la tarjeta Rules: Export (Full backup o Share, sólo firmas), Import
  (lista previa; si choca queda la tuya) y Clean up (lo que ya no existe marcado; instaladores a 14 días y sin uso a
  90, desmarcados; respaldo automático antes de quitar). Una regla de ruta sin su exe toma el filtro cuando vuelve.

v1.01:
- Apps tardaba 1,5 s la primera vez y ~200 ms por filtro: armaba un widget por fila y le pedía a Windows el ícono de
  cada programa en el hilo de la interfaz. Ahora un delegado pinta las filas, los íconos llegan desde un hilo propio
  con caché (`AppIcons`) y los filtros se crean una sola vez: 42 ms la primera entrada y ~10 ms por filtro.
- Menos consumo en segundo plano: reglas e historial se piden al motor seguido solo mientras se ven (`setRefresh`),
  las entradas de Apps se recalculan solo si cambian las reglas y el registro del aviso queda tras
  `GATEBOUNCER_TOAST_TRACE`. El paquete deja de llevar plugins de imagen, SVG y táctiles que no se usan (-1,5 MB).
- El updater (`libs/lgaupdate` rev 4) habla en el idioma de la app. La versión ya no se sube en cada cambio:
  `bump_version.bat` la sube al publicar, como en Mighty Tools. Logo de la barra a 20 px.
- Base para paletas de color: los colores seguían fijos en `theme.h` y en las hojas de estilo. Ahora `src/palette.*`
  los agrupa en 18 roles con un color base cada uno (fondos, bordes, títulos, rótulos del índice, cuatro niveles de
  texto, acento, elegido en selectores, interruptores, estados) y deriva los demás tonos en HSL; `@color(rol:#HEX)`
  pide un tono por grupo cuando el valor se comparte. `Theme::css`/`Theme::color` traducen y la
  ventana se rearma en vivo. Editor sólo de desarrollo (`GATEBOUNCER_PALETTE_EDITOR=1`) y paletas de prueba en
  `resources/palettes/`.
- Permitir usaba el cian de «funciona» (etiquetas) o el violeta del botón principal (botones). Ahora tiene su verde
  (`kAllow*`, rol `allow`) en etiquetas, sugerencia de IA y botones Allow, que pasan al estilo de Block. Las reglas
  temporales dejan el violeta y toman el color de su decisión.
- Settings → App suma Colors: seis paletas JSON embebidas (`Palette::presetIds`), la elegida en HKCU `app/palette`,
  aplicada al arrancar y en vivo; Violet (`default-1`) es la de fábrica. Orden Idioma, Colores, Zoom, con los dos
  desplegables de 130; la página rearmada devuelve el foco al control que lo tenía, así las flechas siguen
  cambiando la paleta. Canal `LGA.GateBouncer.Control.<usuario>`
  («quit») para que el lanzador de desarrollo cierre la ventana como «Salir».
- Las novedades del aviso de update salían siempre en castellano, aunque la ventana estuviera en inglés. Ahora
  `libs/lgaupdate` es la rev 5 (`LgaWhatsNew::displayText()` elige el `text_en` de cada ítem si la app está en inglés)
  y `docs/WhatsNew.md` es bilingüe desde la v1.01 (`languages: [es, en]`, una línea `en:` por ítem).

v1.00:
- Primera versión publicada. El firewall es `GateBouncerEngine.exe`, un servicio que filtra con WFP en modo usuario:
  el primer intento de un programa sin regla se bloquea y avisa, y la decisión vale para el siguiente intento. La
  ventana (`GateBouncer.exe`) tiene el diseño de Mighty Tools en violeta LGA.
- Settings suma la tarjeta App: buscar actualizaciones al iniciar (biblioteca común `libs/lgaupdate`, manifiesto de
  `legandrop/LGA_Updates`), idioma inglés/castellano (`src/i18n*`, tabla controlada por `tools/qa/check_i18n.ps1`) y
  zoom 100/110/120 % por `QT_SCALE_FACTOR`, 110 % de fábrica; cambiar zoom o idioma reinicia la ventana.
- La versión sale de `project(... VERSION)` de CMakeLists.txt; `instalador.bat` la pasa al instalador y `publicar.ps1`
  publica el release.
