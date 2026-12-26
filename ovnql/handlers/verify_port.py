"""Forest leaf shim for `verify port` – real logic lives in ovnql.verify_portsets."""
from ..verify_portsets import verify_handler as verify_port_handler

# keep old name for forest loader
verify_handler = verify_port_handler

args = []  # no extra handler args; port name comes via words parsing in cli._run_verify_port
