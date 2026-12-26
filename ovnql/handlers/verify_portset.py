"""Forest leaf shim for `verify port_set` – real logic in ovnql.verify_portsets."""
from ..verify_portsets import verify_portset_handler as verify_portset_handler
verify_handler = verify_portset_handler
args = []
