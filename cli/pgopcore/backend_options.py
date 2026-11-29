"""Backend choices shared by local session entry points."""
BACKENDS = ("one-shot", "resident")


def add_backend_option(parser):
    parser.add_argument("--backend", choices=BACKENDS, default="one-shot",
                        help="Python AST backend for this session (resident requires Windows).")
