"""Signed-DH handshake helpers (login and peer session)."""


def client_login(sock, uid, priv, rng):
    """U->S: uid,N_c,X. S->U: N_s,Y. U->S: Sig(uid,N_c,N_s,X,Y). Returns server-channel Directions."""
    raise NotImplementedError


def server_login(sock, pubkeys, rng, nonce_store):
    """Verify signature, consume N_s, derive keys, send key-confirmation MAC. Returns (uid, send, recv)."""
    raise NotImplementedError


def initiator_session(sock, sid, me, peer, priv, rng):
    """Alice side: SID,A,B,N_a,X_a,Sig_A -> expect B reply -> key-confirm MACs. Returns (send, recv, mig_key)."""
    raise NotImplementedError


def responder_session(sock, approved_sids, pubkeys, priv, rng):
    """Bob side: cheap SID lookup, then verify sig; mark SID used only after key confirmation."""
    raise NotImplementedError
