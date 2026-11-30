#!/usr/bin/env python3
"""
Telegram macOS Native (Swift) Binary Patcher (Universal: arm64 + x86_64)
Features:
1. Disable Channel Sponsored Messages (AdMessagesHistoryContext.activate & Impl.activate)
2. Disable Search Sponsored Peers (contacts.getSponsoredPeers / _internal_searchAdPeers)
3. Disable Copy / Forward / Save Protection (Peer.isCopyProtected, Message.isCopyProtected, etc.)
4. Remove Paid / Monetization Menus in Settings (Telegram Premium, Telegram Stars, TON/Balance,
   Telegram Business, Send a Gift, Wallet, and Set Emoji Status / Set Profile Color upsells)
"""

import struct
import sys
from pathlib import Path


def read_uleb(buf: bytes, idx: int):
    val = 0
    shift = 0
    while True:
        b = buf[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, idx


def parse_export_trie_swift_symbols(slice_buf: bytes):
    """
    Recover Swift symbols from LC_DYLD_INFO_ONLY export trie (including unstripped
    residual $s sub-trie left behind by strip).
    """
    ncmds, _ = struct.unpack("<II", slice_buf[16:24])
    pos = 32
    export_off, export_size = 0, 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", slice_buf[pos : pos + 8])
        if cmd in (0x22, 0x80000022):  # LC_DYLD_INFO / LC_DYLD_INFO_ONLY
            export_off, export_size = struct.unpack("<II", slice_buf[pos + 40 : pos + 48])
            break
        elif cmd == 0x80000033:  # LC_DYLD_EXPORTS_TRIE
            export_off, export_size = struct.unpack("<II", slice_buf[pos + 8 : pos + 16])
            break
        pos += cmdsize

    if not export_off or not export_size:
        return {}

    trie = slice_buf[export_off : export_off + export_size]

    # 1. Walk stripped root trie to find where overwritten region ends
    visited_root = set()
    max_end = 0

    def walk_root(offset: int):
        nonlocal max_end
        if offset in visited_root or offset >= len(trie):
            return
        visited_root.add(offset)
        idx = offset
        tsize, idx = read_uleb(trie, idx)
        idx += tsize
        num_children = trie[idx]
        idx += 1
        children = []
        for _ in range(num_children):
            end = trie.find(b"\x00", idx)
            idx = end + 1
            c_off, idx = read_uleb(trie, idx)
            children.append(c_off)
        if idx > max_end:
            max_end = idx
        for c_off in children:
            walk_root(c_off)

    walk_root(0)

    # 2. Walk unstripped residual "$s\x00" sub-trie (or normal root trie if unstripped)
    s_pos = trie.rfind(b"$s\x00")
    if s_pos == -1:
        return {}
    start_node, _ = read_uleb(trie, s_pos + 3)
    min_off = max_end if start_node >= max_end else 0

    symbols = {}
    visited = set()
    stack = [(start_node, "_$s")]

    while stack:
        offset, prefix = stack.pop()
        if offset in visited or offset < min_off or offset >= len(trie):
            continue
        visited.add(offset)
        try:
            idx = offset
            tsize, idx = read_uleb(trie, idx)
            if tsize > 0:
                t_idx = idx
                flags, t_idx = read_uleb(trie, t_idx)
                if (flags & 0x08) == 0:
                    sym_off, _ = read_uleb(trie, t_idx)
                    symbols[prefix] = sym_off
            idx += tsize
            if idx >= len(trie):
                continue
            num_children = trie[idx]
            idx += 1
            for _ in range(num_children):
                end = trie.find(b"\x00", idx)
                if end == -1:
                    break
                edge = trie[idx:end].decode("ascii", errors="ignore")
                idx = end + 1
                c_off, idx = read_uleb(trie, idx)
                if min_off <= c_off < len(trie):
                    stack.append((c_off, prefix + edge))
        except Exception:
            continue

    return symbols


def find_ad_messages_activate(slice_buf: bytes):
    name_pos = slice_buf.find(b"_TtC12TelegramCore24AdMessagesHistoryContext\x00")
    if name_pos == -1:
        return None
    # Scan __DATA for RO struct (+0x18 == name_pos), then Class struct (+0x20 == ro)
    data_start = len(slice_buf) // 2
    for ro in range(data_start, len(slice_buf) - 0x40, 8):
        if (struct.unpack_from("<Q", slice_buf, ro + 0x18)[0] & 0xFFFFFFFF) == name_pos:
            for cls in range(data_start, len(slice_buf) - 0xE0, 8):
                if (struct.unpack_from("<Q", slice_buf, cls + 0x20)[0] & 0xFFFFFFFF) == ro:
                    for off in (cls, cls + 0x40):
                        act = struct.unpack_from("<Q", slice_buf, off + 0x98)[0] & 0xFFFFFFFF
                        if 0x4000 < act < data_start:
                            return act
    return None


def sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return (val & (sign_bit - 1)) - (val & sign_bit)


def patch_arm64_slice(buf: bytearray, slice_off: int, slice_size: int) -> int:
    slice_bytes = bytes(buf[slice_off : slice_off + slice_size])
    symbols = parse_export_trie_swift_symbols(slice_bytes)
    print(f"[arm64] Recovered {len(symbols)} Swift symbols from export trie")
    patched = 0

    def write_at(rel_off: int, patch_bytes: bytes, desc: str):
        nonlocal patched
        buf[slice_off + rel_off : slice_off + rel_off + len(patch_bytes)] = patch_bytes
        patched += 1
        print(f"  [arm64] Patched 0x10{rel_off:07x}: {desc}")

    # -------------------------------------------------------------------------
    # 1. Disable Channel Sponsored Ads (AdMessagesHistoryContext)
    # -------------------------------------------------------------------------
    ad_act = symbols.get("_$s12TelegramCore24AdMessagesHistoryContextC8activateyyF")
    if not ad_act:
        ad_act = find_ad_messages_activate(slice_bytes)
    if ad_act:
        write_at(ad_act, bytes.fromhex("c0035fd6"), "AdMessagesHistoryContext.activate() -> ret")
        # Find the closure right after activate()'s return (ret / retab) that calls AdMessagesHistoryContextImpl.activate()
        passed_ret = False
        for off in range(ad_act + 4, ad_act + 0x60, 4):
            ins = struct.unpack("<I", slice_bytes[off : off + 4])[0]
            if ins in (0xD65F03C0, 0xD65F0FFF):  # ret / retab
                passed_ret = True
                continue
            if passed_ret and (ins >> 26) == 0b100101:  # BL in closure
                target = (off + sign_extend(ins & 0x3FFFFFF, 26) * 4) & 0xFFFFFFFF
                write_at(target, bytes.fromhex("c0035fd6"), "AdMessagesHistoryContextImpl.activate() -> ret")
                break

    # -------------------------------------------------------------------------
    # 2. Disable Search Sponsored Peers (contacts.getSponsoredPeers)
    # -------------------------------------------------------------------------
    ad_peer_deinit = symbols.get("_$s12TelegramCore6AdPeerCfD")
    if ad_peer_deinit:
        for scan in range(ad_peer_deinit, ad_peer_deinit + 0x1000, 4):
            i0, i1, i2 = struct.unpack("<III", slice_bytes[scan : scan + 12])
            # ldr xN, [x0] (0xf9400000) followed by cmp xN, #1/#2 (0xf100001f) and b.ne (0x54000001)
            if (i0 & 0xFFC003E0) == 0xF9400000 and (i1 & 0xFF00001F) == 0xF100001F and (i2 & 0xFF00001F) == 0x54000001:
                write_at(
                    scan + 8,
                    bytes.fromhex("1f2003d5"),
                    "searchAdPeers response handler -> force .sponsoredPeersEmpty",
                )
                break

    # -------------------------------------------------------------------------
    # 3. Disable Copy / Forward / Save Protection
    # -------------------------------------------------------------------------
    copy_syms = [
        k
        for k in symbols
        if ("isCopyProtected" in k or "isCopyProtectionEnabled" in k)
        and (k.endswith("vg") or k.endswith("F"))
    ]
    for sym in sorted(copy_syms):
        off = symbols[sym]
        # mov w0, #0; ret
        write_at(off, bytes.fromhex("00008052c0035fd6"), f"{sym} -> return false")

    # -------------------------------------------------------------------------
    # 4. Remove Paid / Monetization Menus in Settings (AccountViewController)
    # -------------------------------------------------------------------------
    acct_start = symbols.get("_$s10SettingsUI21AccountViewControllerC15defaultBarTitleSSvg")
    spb_str = slice_bytes.find(b"stars_purchase_blocked\x00")
    if acct_start and spb_str != -1:
        spb_page = spb_str & ~0xFFF
        spb_pageoff = spb_str & 0xFFF
        ref_off = None
        for off in range(acct_start, acct_start + 0x4000, 4):
            i0, i1 = struct.unpack("<II", slice_bytes[off : off + 8])
            if (i0 & 0x9F000000) == 0x90000000:
                immlo = (i0 >> 29) & 3
                immhi = (i0 >> 5) & 0x7FFFF
                imm = sign_extend((immhi << 2) | immlo, 21) << 12
                page = (off & ~0xFFF) + imm
                if page == spb_page and (i1 & 0xFFC00000) == 0x91000000:
                    if ((i1 >> 10) & 0xFFF) == spb_pageoff:
                        ref_off = off
                        break

        if ref_off:
            # 4A. Main Paid Section (Telegram Premium, Stars, TON, Business, Send a Gift)
            for scan in range(ref_off - 4, ref_off - 0x120, -4):
                ins = struct.unpack("<I", slice_bytes[scan : scan + 4])[0]
                if (ins & 0xFFF8001F) == 0x37000000:  # tbnz w0, #0, ...
                    imm14 = sign_extend((ins >> 5) & 0x3FFF, 14)
                    if 0x80 < imm14 * 4 < 0x500:
                        b_ins = 0x14000000 | (imm14 & 0x3FFFFFF)
                        write_at(
                            scan,
                            struct.pack("<I", b_ins),
                            "Settings: Hide Premium / Stars / TON / Business / Send a Gift section",
                        )
                        break

            # 4B. Wallet menu row ("wallet_available" in the same function)
            wa_str = slice_bytes.find(b"wallet_available\x00")
            if wa_str != -1:
                wa_page = wa_str & ~0xFFF
                wa_pageoff = wa_str & 0xFFF
                for off in range(acct_start, ref_off, 4):
                    i0, i1 = struct.unpack("<II", slice_bytes[off : off + 8])
                    if (i0 & 0x9F000000) == 0x90000000:
                        immlo = (i0 >> 29) & 3
                        immhi = (i0 >> 5) & 0x7FFFF
                        imm = sign_extend((immhi << 2) | immlo, 21) << 12
                        if (off & ~0xFFF) + imm == wa_page and ((i1 >> 10) & 0xFFF) == wa_pageoff:
                            for wscan in range(off + 8, off + 0x50, 4):
                                wins = struct.unpack("<I", slice_bytes[wscan : wscan + 4])[0]
                                if (wins & 0xFFF80000) == 0x36000000:  # tbz wN, #0, ...
                                    imm14 = sign_extend((wins >> 5) & 0x3FFF, 14)
                                    b_ins = 0x14000000 | (imm14 & 0x3FFFFFF)
                                    write_at(
                                        wscan,
                                        struct.pack("<I", b_ins),
                                        "Settings: Hide Wallet menu row",
                                    )
                                    break
                            break

            # 4C. Top "Set Emoji Status / Set Profile Color" upsell rows
            peer_main = symbols.get("_$s12TelegramCore16peerViewMainPeery7Postbox0F0_pSgAC0fD0CF")
            if peer_main:
                for off in range(acct_start, ref_off, 4):
                    i0, i1 = struct.unpack("<II", slice_bytes[off : off + 8])
                    if (i0 >> 26) == 0b100101 and (i1 & 0xFF00001F) == 0xB4000000:  # bl + cbz x0
                        target = (off + sign_extend(i0 & 0x3FFFFFF, 26) * 4) & 0xFFFFFFFF
                        if target == peer_main:
                            write_at(
                                off,
                                bytes.fromhex("000080d2"),
                                "Settings: Hide Set Emoji Status & Set Profile Color upsell rows",
                            )
                            break

    # -------------------------------------------------------------------------
    # 5. Bypass macOS Sequoia/Tahoe TCC App Group Container Check (Ad-hoc Sign)
    #    Redirect containerURLForSecurityApplicationGroupIdentifier: -> homeDirectoryForCurrentUser
    #    and store app data in ~/Library/TGData instead of ~/Library/Group Containers/...
    # -------------------------------------------------------------------------
    sel_needle = b"containerURLForSecurityApplicationGroupIdentifier:\x00"
    sel_pos = slice_bytes.find(sel_needle)
    if sel_pos != -1:
        sel_repl = b"homeDirectoryForCurrentUser\x00".ljust(len(sel_needle), b"\x00")
        write_at(sel_pos, sel_repl, "Selector redirect -> homeDirectoryForCurrentUser")

    # Find the "NSApplicationCrashOnExceptions" reference in appGroupUrl
    grp_str = slice_bytes.find(b"NSApplicationCrashOnExceptions\x00")
    if grp_str != -1:
        grp_page = grp_str & ~0xFFF
        grp_pageoff = grp_str & 0xFFF
        for off in range(0, len(slice_bytes) - 8, 4):
            i0, i1 = struct.unpack("<II", slice_bytes[off : off + 8])
            if (i0 & 0x9F000000) == 0x90000000 and (i1 & 0xFFC00000) == 0x91000000:
                immlo = (i0 >> 29) & 3
                immhi = (i0 >> 5) & 0x7FFFF
                imm = sign_extend((immhi << 2) | immlo, 21) << 12
                if (off & ~0xFFF) + imm == grp_page and ((i1 >> 10) & 0xFFF) == grp_pageoff:
                    # Find the 1-instruction thunk `b <subfolder_fn>` shortly after appGroupUrl
                    found_thunk = False
                    for scan in range(off, off + 0x600, 4):
                        ins = struct.unpack("<I", slice_bytes[scan : scan + 4])[0]
                        prev_ins = struct.unpack("<I", slice_bytes[scan - 4 : scan])[0]
                        if (ins >> 26) == 0b000101 and prev_ins in (0xD65F03C0, 0xD65F0FFF):
                            imm26 = sign_extend(ins & 0x3FFFFFF, 26)
                            if 0x100 < imm26 * 4 < 0x2000:
                                subfolder_fn = (scan + imm26 * 4) & 0xFFFFFFFF
                                migration_fn = scan + 4
                                # Return Swift small string "Library/TGData" (14 bytes)
                                # x0 = 0x2f7972617262694c ("Library/"), x1 = 0xee00617461444754 ("TGData" + 0xee)
                                subfolder_patch = bytes.fromhex(
                                    "80298dd2404caef2204ccef220efe5f281ea88d28128acf2812eccf201c0fdf2c0035fd6"
                                )
                                write_at(subfolder_fn, subfolder_patch, 'Container subfolder -> "Library/TGData"')
                                write_at(migration_fn, bytes.fromhex("c0035fd6"), "Skip legacy Group Container migration -> ret")
                                found_thunk = True
                                break
                    if found_thunk:
                        break

    # -------------------------------------------------------------------------
    # 6. Allow Hiding Translation Bar Without Telegram Premium (Kill Paywall)
    # -------------------------------------------------------------------------
    hide_paywall_fn = symbols.get("_$s12Localization4L10nC35chatTranslateMenuHidePaywallTooltipSSvgZ")
    if hide_paywall_fn:
        for off in range(0x4000, min(len(slice_bytes), 0x5200000), 4):
            ins = struct.unpack("<I", slice_bytes[off : off + 4])[0]
            if (ins >> 26) == 0b100101:
                target = (off + sign_extend(ins & 0x3FFFFFF, 26) * 4) & 0xFFFFFFFF
                if target == hide_paywall_fn:
                    for scan in range(off - 4, max(0x4000, off - 0x280), -4):
                        i0, i1 = struct.unpack("<II", slice_bytes[scan : scan + 8])
                        if i0 == 0xD63F0100 and (i1 & 0xFFF8001F) == 0x36000000:  # blr x8; tbz w0, #0, ...
                            write_at(
                                scan + 4,
                                bytes.fromhex("1f2003d5"),  # nop
                                "Translate: Allow hiding translation bar without Premium",
                            )
                            break
                    break

    # -------------------------------------------------------------------------
    # 7. Disable Auto-Update Checks & Update Notifications
    # -------------------------------------------------------------------------
    upd_xml_pos = slice_bytes.find(b"macos_stable_updates_xml\x00")
    if upd_xml_pos != -1:
        write_at(upd_xml_pos, b"\x00" * 25, "Updater: Clear macos_stable_updates_xml channel")

    for sel_name in (b"bestValidUpdateInAppcast:forUpdater:\x00", b"feedURLStringForUpdater:\x00"):
        sel_off = slice_bytes.find(sel_name)
        if sel_off != -1:
            for p in range(0x3000000, len(slice_bytes) - 12, 4):
                rel = struct.unpack_from("<i", slice_bytes, p)[0]
                target = p + rel
                if 0x3800000 <= target <= len(slice_bytes) - 8:
                    if (struct.unpack_from("<Q", slice_bytes, target)[0] & 0x7FFFFFF) == sel_off:
                        imp_rel = struct.unpack_from("<i", slice_bytes, p + 8)[0]
                        if imp_rel != 0:
                            imp = (p + 8 + imp_rel) & 0xFFFFFFFF
                            if 0x4000 < imp < 0x3C00000:
                                write_at(
                                    imp,
                                    bytes.fromhex("000080d2c0035fd6"),
                                    f"Updater: {sel_name.decode().strip(chr(0))} -> return nil",
                                )
                                break

    req_xml = symbols.get(
        "_$s12TelegramCore17requestUpdatesXml7account6source14SwiftSignalKit0I0Cy10Foundation4DataVAA20InternalUpdaterErrorOGAA7AccountC_SStF"
    )
    if req_xml:
        for off in range(req_xml, min(len(slice_bytes) - 8, req_xml + 0x90), 4):
            if slice_bytes[off : off + 8] == bytes.fromhex("e00316aae10315aa"):
                write_at(off, bytes.fromhex("000080d20100fcd2"), "Updater: requestUpdatesXml -> empty source")
                break

    app_upd = symbols.get(
        "_$s12TelegramCore19AccountStateManagerC13appUpdateInfo14SwiftSignalKit0J0CyAA03AppgH0VSgAE7NoErrorOGvg"
    )
    if app_upd:
        for off in range(app_upd, min(len(slice_bytes) - 12, app_upd + 0x100), 4):
            i0, i1, i2 = struct.unpack_from("<III", slice_bytes, off)
            if (i0 & 0x9F000000) == 0x90000000 and (i1 & 0xFFC00000) == 0x91000000 and i2 == 0xA9014C08:
                immlo = (i0 >> 29) & 3
                immhi = (i0 >> 5) & 0x7FFFF
                imm = sign_extend((immhi << 2) | immlo, 21) << 12
                closure_fn = ((off & ~0xFFF) + imm + ((i1 >> 10) & 0xFFF)) & 0xFFFFFFFF
                write_at(closure_fn, bytes.fromhex("c0035fd6"), "Updater: AccountStateManager.appUpdateInfo -> suppress")
                break

    return patched


def patch_x86_64_slice(buf: bytearray, slice_off: int, slice_size: int) -> int:
    slice_bytes = bytes(buf[slice_off : slice_off + slice_size])
    symbols = parse_export_trie_swift_symbols(slice_bytes)
    print(f"[x86_64] Recovered {len(symbols)} Swift symbols from export trie")
    patched = 0

    def write_at(rel_off: int, patch_bytes: bytes, desc: str):
        nonlocal patched
        buf[slice_off + rel_off : slice_off + rel_off + len(patch_bytes)] = patch_bytes
        patched += 1
        print(f"  [x86_64] Patched 0x10{rel_off:07x}: {desc}")

    # -------------------------------------------------------------------------
    # 1. Disable Channel Sponsored Ads (AdMessagesHistoryContext)
    # -------------------------------------------------------------------------
    ad_act = symbols.get("_$s12TelegramCore24AdMessagesHistoryContextC8activateyyF")
    if not ad_act:
        ad_act = find_ad_messages_activate(slice_bytes)
    if ad_act:
        write_at(ad_act, b"\xc3", "AdMessagesHistoryContext.activate() -> retq")
        for off in range(ad_act + 0x20, ad_act + 0x60):
            if slice_bytes[off] == 0xE8:  # callq rel32
                rel32 = struct.unpack("<i", slice_bytes[off + 1 : off + 5])[0]
                target = (off + 5 + rel32) & 0xFFFFFFFF
                if slice_bytes[target : target + 4] == b"\x55\x48\x89\xe5":
                    write_at(target, b"\xc3", "AdMessagesHistoryContextImpl.activate() -> retq")
                    break

    # -------------------------------------------------------------------------
    # 2. Disable Search Sponsored Peers (contacts.getSponsoredPeers)
    # -------------------------------------------------------------------------
    ad_peer_deinit = symbols.get("_$s12TelegramCore6AdPeerCfD")
    if ad_peer_deinit:
        idx = slice_bytes.find(b"\x48\x83\xfb\x02\x75", ad_peer_deinit, ad_peer_deinit + 0x1000)
        if idx != -1:
            write_at(
                idx + 4,
                b"\x90\x90",
                "searchAdPeers response handler -> force .sponsoredPeersEmpty",
            )

    # -------------------------------------------------------------------------
    # 3. Disable Copy / Forward / Save Protection
    # -------------------------------------------------------------------------
    copy_syms = [
        k
        for k in symbols
        if ("isCopyProtected" in k or "isCopyProtectionEnabled" in k)
        and (k.endswith("vg") or k.endswith("F"))
    ]
    for sym in sorted(copy_syms):
        off = symbols[sym]
        write_at(off, b"\x31\xc0\xc3", f"{sym} -> return false")

    # -------------------------------------------------------------------------
    # 4. Remove Paid / Monetization Menus in Settings (AccountViewController)
    # -------------------------------------------------------------------------
    acct_start = symbols.get("_$s10SettingsUI21AccountViewControllerC15defaultBarTitleSSvg")
    spb_str = slice_bytes.find(b"stars_purchase_blocked\x00")
    if acct_start and spb_str != -1:
        ref_off = None
        for off in range(acct_start, acct_start + 0x4000):
            if slice_bytes[off : off + 2] == b"\x48\x8d" and (slice_bytes[off + 2] & 0xC7) == 0x05:
                disp = struct.unpack("<i", slice_bytes[off + 3 : off + 7])[0]
                if (off + 7 + disp) == (spb_str - 0x20):
                    ref_off = off
                    break

        if ref_off:
            # 4A. Main Paid Section
            for scan in range(ref_off - 8, ref_off - 0x120, -1):
                if slice_bytes[scan : scan + 4] == b"\xa8\x01\x0f\x85":
                    rel32 = struct.unpack("<i", slice_bytes[scan + 4 : scan + 8])[0]
                    if 0x100 < rel32 < 0x600:
                        jmp_patch = b"\xe9" + struct.pack("<i", rel32 + 1) + b"\x90"
                        write_at(
                            scan + 2,
                            jmp_patch,
                            "Settings: Hide Premium / Stars / TON / Business / Send a Gift section",
                        )
                        break

            # 4B. Wallet menu row
            wa_str = slice_bytes.find(b"wallet_available\x00")
            if wa_str != -1:
                for off in range(acct_start, ref_off):
                    if slice_bytes[off : off + 2] == b"\x48\x8d" and (slice_bytes[off + 2] & 0xC7) == 0x05:
                        disp = struct.unpack("<i", slice_bytes[off + 3 : off + 7])[0]
                        if (off + 7 + disp) == (wa_str - 0x20):
                            for wscan in range(off + 7, off + 0x60):
                                if slice_bytes[wscan : wscan + 2] == b"\x0f\x84":
                                    rel32 = struct.unpack("<i", slice_bytes[wscan + 2 : wscan + 6])[0]
                                    if 0x40 < rel32 < 0x200:
                                        jmp_patch = b"\xe9" + struct.pack("<i", rel32 + 1) + b"\x90"
                                        write_at(
                                            wscan,
                                            jmp_patch,
                                            "Settings: Hide Wallet menu row",
                                        )
                                        break
                            break

            # 4C. Top "Set Emoji Status / Set Profile Color" upsell rows
            peer_main = symbols.get("_$s12TelegramCore16peerViewMainPeery7Postbox0F0_pSgAC0fD0CF")
            if peer_main:
                for off in range(acct_start, ref_off):
                    if (
                        slice_bytes[off] == 0xE8
                        and slice_bytes[off + 5 : off + 10] == b"\x48\x85\xc0\x0f\x84"
                    ):
                        rel32 = struct.unpack("<i", slice_bytes[off + 1 : off + 5])[0]
                        if ((off + 5 + rel32) & 0xFFFFFFFF) == peer_main:
                            write_at(
                                off,
                                b"\x31\xc0\x90\x90\x90",
                                "Settings: Hide Set Emoji Status & Set Profile Color upsell rows",
                            )
                            break

    # -------------------------------------------------------------------------
    # 5. Bypass macOS Sequoia/Tahoe TCC App Group Container Check (Ad-hoc Sign)
    #    Redirect containerURLForSecurityApplicationGroupIdentifier: -> homeDirectoryForCurrentUser
    #    and store app data in ~/Library/TGData instead of ~/Library/Group Containers/...
    # -------------------------------------------------------------------------
    sel_needle = b"containerURLForSecurityApplicationGroupIdentifier:\x00"
    sel_pos = slice_bytes.find(sel_needle)
    if sel_pos != -1:
        sel_repl = b"homeDirectoryForCurrentUser\x00".ljust(len(sel_needle), b"\x00")
        write_at(sel_pos, sel_repl, "Selector redirect -> homeDirectoryForCurrentUser")

    # Find the "6N38VWS5BX.ru.keepcoder.Telegram" reference in appGroupUrl on x86_64
    grp_str = slice_bytes.find(b"6N38VWS5BX.ru.keepcoder.Telegram\x00")
    if grp_str != -1:
        for off in range(0, len(slice_bytes) - 7):
            if slice_bytes[off : off + 2] == b"\x48\x8d" and (slice_bytes[off + 2] & 0xC7) == 0x05:
                disp = struct.unpack("<i", slice_bytes[off + 3 : off + 7])[0]
                if (off + 7 + disp) in (grp_str, grp_str - 0x20):
                    # Find the thunk `pushq %rbp; movq %rsp, %rbp; popq %rbp; jmp <subfolder_fn>` shortly after appGroupUrl
                    found_thunk = False
                    for scan in range(off, off + 0x600):
                        if slice_bytes[scan : scan + 6] == b"\x55\x48\x89\xe5\x5d\xe9":
                            rel32 = struct.unpack("<i", slice_bytes[scan + 6 : scan + 10])[0]
                            if 0x100 < rel32 < 0x2000:
                                subfolder_fn = (scan + 10 + rel32) & 0xFFFFFFFF
                                migration_fn = (scan + 0x10) & ~0xF
                                # movabsq $0x2f7972617262694c, %rax; movabsq $0xee00617461444754, %rdx; retq
                                subfolder_patch = (
                                    b"\x48\xb8"
                                    + struct.pack("<Q", 0x2F7972617262694C)
                                    + b"\x48\xba"
                                    + struct.pack("<Q", 0xEE00617461444754)
                                    + b"\xc3"
                                )
                                write_at(subfolder_fn, subfolder_patch, 'Container subfolder -> "Library/TGData"')
                                write_at(migration_fn, b"\xc3", "Skip legacy Group Container migration -> retq")
                                found_thunk = True
                                break
                    if found_thunk:
                        break

    # -------------------------------------------------------------------------
    # 6. Allow Hiding Translation Bar Without Telegram Premium (Kill Paywall)
    # -------------------------------------------------------------------------
    hide_paywall_fn = symbols.get("_$s12Localization4L10nC35chatTranslateMenuHidePaywallTooltipSSvgZ")
    if hide_paywall_fn:
        for off in range(0x4000, min(len(slice_bytes), 0x5200000)):
            if slice_bytes[off] == 0xE8:
                rel32 = struct.unpack("<i", slice_bytes[off + 1 : off + 5])[0]
                if ((off + 5 + rel32) & 0xFFFFFFFF) == hide_paywall_fn:
                    for scan in range(off - 8, max(0x4000, off - 0x280), -1):
                        if slice_bytes[scan : scan + 7] == b"\xff\x51\x48\xa8\x01\x0f\x84":
                            write_at(
                                scan + 5,
                                b"\x90" * 6,
                                "Translate: Allow hiding translation bar without Premium",
                            )
                            break
                    break

    # -------------------------------------------------------------------------
    # 7. Disable Auto-Update Checks & Update Notifications
    # -------------------------------------------------------------------------
    upd_xml_pos = slice_bytes.find(b"macos_stable_updates_xml\x00")
    if upd_xml_pos != -1:
        write_at(upd_xml_pos, b"\x00" * 25, "Updater: Clear macos_stable_updates_xml channel")

    for sel_name in (b"bestValidUpdateInAppcast:forUpdater:\x00", b"feedURLStringForUpdater:\x00"):
        sel_off = slice_bytes.find(sel_name)
        if sel_off != -1:
            for p in range(0x4000000, len(slice_bytes) - 24, 8):
                n_va, _, i_va = struct.unpack_from("<QQQ", slice_bytes, p)
                if (n_va & 0xFFFFFFFF) == sel_off and (i_va & 0xFFFFFFFF) != 0:
                    imp = i_va & 0xFFFFFFFF
                    if 0x4000 < imp < 0x4600000:
                        write_at(imp, b"\x31\xc0\xc3", f"Updater: {sel_name.decode().strip(chr(0))} -> return nil")
                        break

    req_xml = symbols.get(
        "_$s12TelegramCore17requestUpdatesXml7account6source14SwiftSignalKit0I0Cy10Foundation4DataVAA20InternalUpdaterErrorOGAA7AccountC_SStF"
    )
    if req_xml:
        idx = slice_bytes.find(b"\x4c\x89\xff\x4c\x89\xf6", req_xml, req_xml + 0x90)
        if idx != -1:
            write_at(idx, b"\x31\xff\x90", "Updater: requestUpdatesXml -> empty source")

    app_upd = symbols.get(
        "_$s12TelegramCore19AccountStateManagerC13appUpdateInfo14SwiftSignalKit0J0CyAA03AppgH0VSgAE7NoErrorOGvg"
    )
    if app_upd:
        for off in range(app_upd, min(len(slice_bytes) - 16, app_upd + 0x100)):
            if slice_bytes[off : off + 3] == b"\x48\x8d\x05" and slice_bytes[off + 7 : off + 11] == b"\x49\x89\x46\x10":
                disp = struct.unpack_from("<i", slice_bytes, off + 3)[0]
                closure_fn = (off + 7 + disp) & 0xFFFFFFFF
                write_at(closure_fn, b"\xc3", "Updater: AccountStateManager.appUpdateInfo -> suppress")
                break

    return patched


def patch_telegram_binary(bin_path: Path):
    data = bytearray(bin_path.read_bytes())
    magic = struct.unpack(">I", data[:4])[0]
    total_patched = 0

    if magic == 0xCAFEBABE:
        nfat = struct.unpack(">I", data[4:8])[0]
        for i in range(nfat):
            cputype, _, offset, size, _ = struct.unpack(">IIIII", data[8 + i * 20 : 8 + (i + 1) * 20])
            if cputype == 0x0100000C:  # CPU_TYPE_ARM64
                total_patched += patch_arm64_slice(data, offset, size)
            elif cputype == 0x01000007:  # CPU_TYPE_X86_64
                total_patched += patch_x86_64_slice(data, offset, size)
    else:
        cputype = struct.unpack("<I", data[4:8])[0]
        if cputype == 0x0100000C:
            total_patched += patch_arm64_slice(data, 0, len(data))
        elif cputype == 0x01000007:
            total_patched += patch_x86_64_slice(data, 0, len(data))

    if total_patched == 0:
        raise RuntimeError("No patches were applied! Binary structure may have changed.")

    bin_path.write_bytes(data)
    print(f"\nSuccessfully applied {total_patched} binary patches to {bin_path}")


if __name__ == "__main__":
    import plistlib

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("./Telegram.app/Contents/MacOS/Telegram")
    patch_telegram_binary(target)
    shared_core = target.parent.parent / "Frameworks" / "SharedCore.framework" / "Versions" / "A" / "SharedCore"
    if shared_core.exists():
        print(f"\nFound SharedCore.framework at {shared_core}, patching...")
        patch_telegram_binary(shared_core)
    info_plist = target.parent.parent / "Info.plist"
    if info_plist.exists():
        with info_plist.open("rb") as f:
            plist_data = plistlib.load(f)
        if "SUFeedURL" in plist_data:
            plist_data["SUFeedURL"] = "http://127.0.0.1:65535/versions.xml"
            with info_plist.open("wb") as f:
                plistlib.dump(plist_data, f)
            print(f"Redirected SUFeedURL to localhost in {info_plist}")
