# wg_utils.py
import nacl.public
import nacl.encoding
import base64

def generate_keypair():
    """Return (private_key_base64, public_key_base64) for WireGuard (Curve25519)."""
    private = nacl.public.PrivateKey.generate()
    public = private.public_key
    priv_b64 = base64.b64encode(bytes(private)).decode()
    pub_b64 = base64.b64encode(bytes(public)).decode()
    return priv_b64, pub_b64

def make_peer_config(client_priv_b64: str, client_pub_b64: str,
                     server_pub_b64: str, server_endpoint: str,
                     server_allowed_ips="0.0.0.0/0", client_addr="10.10.10.2/32",
                     listen_port=None, dns=None):
    """Return text content of a WireGuard .conf for the client."""
    lines = ["[Interface]"]
    lines.append(f"PrivateKey = {client_priv_b64}")
    lines.append(f"Address = {client_addr}")
    if dns:
        lines.append(f"DNS = {dns}")
    lines.append("")
    lines.append("[Peer]")
    lines.append(f"PublicKey = {server_pub_b64}")
    if listen_port:
        lines.append(f"Endpoint = {server_endpoint}:{listen_port}")
    else:
        lines.append(f"Endpoint = {server_endpoint}")
    lines.append(f"AllowedIPs = {server_allowed_ips}")
    lines.append("PersistentKeepalive = 25")
    return "\n".join(lines)
