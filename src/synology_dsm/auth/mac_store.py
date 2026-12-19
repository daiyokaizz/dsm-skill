"""In-place Keychain updates. keyring 25's set_password deletes before adding."""

import ctypes as ct


def set_item(service: str, name: str, value: str, *, existing: bool):
    from keyring.backends.macOS import api

    # Use the same generic-password selectors as keyring's get_password.
    fields = {
        "kSecClass": api.k_("kSecClassGenericPassword"),
        "kSecAttrService": service,
        "kSecAttrAccount": name,
    }
    data = value.encode("utf-8")
    make_data = api._found.CFDataCreate
    make_data.argtypes = (ct.c_void_p, ct.c_char_p, ct.c_long)
    make_data.restype = ct.c_void_p
    payload = ct.c_void_p(make_data(None, data, len(data)))
    if not payload.value:
        raise MemoryError
    owned = [payload]
    try:
        if existing:
            query = ct.c_void_p(api.create_query(**fields))
            owned.append(query)
            changes = ct.c_void_p(api.create_query(kSecValueData=payload))
            owned.append(changes)
            update = api._sec.SecItemUpdate
            update.argtypes = (ct.c_void_p, ct.c_void_p)
            update.restype = ct.c_int32
            status = update(query, changes)
        else:
            query = ct.c_void_p(api.create_query(**fields, kSecValueData=payload))
            owned.append(query)
            status = api.SecItemAdd(query, None)
        api.Error.raise_for_status(status)
    finally:
        for obj in reversed(owned):
            if obj.value:
                api._found.CFRelease(obj)
