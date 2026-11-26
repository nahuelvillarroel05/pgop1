# Perfiles de la candidata

Usá Python 3.14 y un entorno virtual nuevo. El ZIP de 013-B incluye rueda de producto, wheels Windows x64, locks y el instalador de perfiles `scripts/install.py`. Ejecutalo con el Python del entorno. Conservá el checkout restaurado desde el bundle para las pruebas Git y el servidor MCP.

| Perfil | Componentes |
|---|---|
| core | Wheel PGOPCore. Adquisición, búsqueda, CLI y contextos usan la biblioteca estándar. |
| panel | Core más las nueve ruedas fijadas en el lock TUI del kit 012. |
| mcp | Core, módulos MCP del checkout y cierre del SDK en `public_profile/requirements.lock`. |
| dev | Panel, MCP y backend de construcción con sus transitivas en `build.lock`. unittest forma parte de Python. |

La instalación del expediente usa `--no-index --require-hashes --only-binary=:all:`. Para obtener las wheels MCP en otra plataforma, usá `python -m pip download --only-binary=:all: --require-hashes -r public_profile/requirements.lock`. La presentación y la suite de Windows nativa requieren NTFS local. En Linux los controles nativos se omiten explícitamente. Las herramientas de reproducción de ConPTY se instalan aparte en el entorno del evaluador.
