# Perfiles de la candidata

Usá Python 3.14 y un entorno virtual nuevo. El ZIP de 013-B incluye rueda de producto, wheels Windows x64, locks y el instalador de perfiles `scripts/install.py`. Ejecutalo con el Python del entorno. Conservá el checkout restaurado desde el bundle para las pruebas Git y el servidor MCP.

| Perfil | Componentes |
|---|---|
| core | Wheel PGOPCore. Adquisición, búsqueda, CLI y contextos usan la biblioteca estándar. |
| panel | Core más las nueve ruedas fijadas en el lock TUI del kit 012. |
| mcp | Core, módulos MCP del checkout y cierre del SDK en `public_profile/requirements.lock`. |
| dev | Panel, MCP y backend de construcción con sus transitivas en `build.lock`. unittest forma parte de Python. |

La instalación del expediente usa `--no-index --require-hashes --only-binary=:all:`. Para obtener las wheels MCP en otra plataforma, usá `python -m pip download --only-binary=:all: --require-hashes -r public_profile/requirements.lock`. La presentación y la suite de Windows nativa requieren NTFS local. En Linux los controles nativos se omiten explícitamente. Las herramientas de reproducción de ConPTY se instalan aparte en el entorno del evaluador.

## Dev15 en Linux

En Linux x86-64 sobre ext4, el propietario puede iniciar el verificador JSONL desde un directorio de proyecto y conceder archivos Python individuales. Cada sesión vuelve a comprobar el directorio, la identidad y el contenido de cada fuente admitida. El conjunto de rutas se limita a las concedidas por el propietario y la cobertura del proyecto es parcial.

```sh
python -m pgopcore.structural_index --allow-source src/example.py
```

El backend residente usa el mismo protocolo y necesita un servicio de usuario con cgroup v2 delegado. El propietario sitúa al coordinador en el subgrupo `controller`, activa los controladores CPU, memoria y PID en la unidad y establece una cuota agregada de hasta el 15 % del host. El trabajador abre su tubería de solicitudes bajo un límite de un proceso, 96 MiB y cero swap. El supervisor comprueba los valores y la pertenencia antes de entregar contenido. En Python, `AgentSession(root, sources=[...], backend="resident")` da acceso al mismo verificador y a `AutonomousResolver`.

El perfil histórico de Windows usa las comprobaciones nativas NTFS y de arquitectura. El perfil Server 2025 para build 26100 y tipo de producto 3 está pendiente de calificación. Los recibos de captura identifican el perfil. La recuperación de un recibo histórico conserva el hash de su captura original. Para comprobar vigencia hay que verificar de nuevo el predicado contra el identificador de captura.
