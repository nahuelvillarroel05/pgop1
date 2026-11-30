"""Backend choices shared by local session entry points."""
BACKENDS = ("one-shot", "resident")


def add_backend_option(parser):
    parser.add_argument("--allow-source", action="append", help="Exact project-relative Python source granted by the Linux session owner. Repeat for each source.")
    parser.add_argument("--backend", choices=BACKENDS, default="one-shot",
                        help="Python AST backend for this session (resident requires native process controls).")
