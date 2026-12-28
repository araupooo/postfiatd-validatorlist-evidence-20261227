#!/usr/bin/env python3
"""Synthetic stdlib model of postfiatd validator list / UNL and manifest handling.

This harness does NOT execute postfiatd. It re-implements, in miniature,
decision rules read from the pinned source (manifest deserialize/verify/cache,
publisher-list disposition, list threshold, quorum, trusted-set update,
negative-UNL effect, pending-list rotation/cleanup, broadcast gate, and
site refresh clamp) and checks hand-derived expectations. See REPORT.md
for file:line citations.
"""
import argparse, hashlib, json, math, sys
from collections import deque

MAX_U32 = 0xFFFFFFFF
SUPPORTED_VERSIONS = (1, 2)          # ValidatorList.h supportedListVersions
MAX_BLOBS = 5                        # ValidatorList.h maxSupportedBlobs
DEFAULT_MAX_UNTRUSTED = 1000         # Manifest.h defaultMaxUntrustedManifests
# ListDisposition / PublisherStatus ordered by desirability (lower = better)
DISP = {"accepted":0,"expired":1,"pending":2,"same_sequence":3,
        "known_sequence":4,"stale":5,"untrusted":6,
        "unsupported_version":7,"invalid":8}
PSTATUS = {"available":0,"expired":1,"unavailable":2,"revoked":3}

def revoked_seq(seq): return seq == MAX_U32

def deserialize_manifest(m):
    """m: dict of abstract fields. Returns True if structurally accepted."""
    if not m.get("master") or not m.get("master_sig") or "sequence" not in m:
        return False
    if m.get("version", 0) != 0: return False
    if not m.get("master_type_ok", True): return False
    if m.get("domain") is not None and not m.get("domain_ok", True): return False
    if revoked_seq(m["sequence"]):
        return not m.get("signing") and not m.get("signing_sig")
    if not m.get("signing") or not m.get("signing_sig"): return False
    if not m.get("signing_type_ok", True): return False
    return m["signing"] != m["master"]

def verify_manifest(seq, signing, signing_sig_ok, master_sig_ok):
    if not revoked_seq(seq) and not signing: return False
    if not revoked_seq(seq) and not signing_sig_ok: return False
    return bool(master_sig_ok)

class ManifestCache:
    def __init__(self, max_untrusted=DEFAULT_MAX_UNTRUSTED):
        self.map={}; self.signing_to_master={}; self.untrusted=set()
        self.order=deque(); self.max_untrusted=max_untrusted; self.seq=0
    def apply(self, master, signing, seq, sig_ok=True, capped=True):
        cur=self.map.get(master)
        if cur is not None and seq <= cur[1]: return "stale"
        if not sig_ok: return "invalid"
        if master in self.signing_to_master: return "badMasterKey"
        rev=revoked_seq(seq)
        if not rev:
            if not signing: return "invalid"
            if signing in self.signing_to_master: return "badEphemeralKey"
            if signing in self.map: return "badEphemeralKey"
        if not capped: self.untrusted.discard(master)
        if cur is None:
            if capped and self.max_untrusted==0: return "untrustedCapacity"
            if not rev: self.signing_to_master[signing]=master
            if capped:
                self.untrusted.add(master); self.order.append(master)
            self.map[master]=(signing,seq)
            if capped: self._evict()
        else:
            old_signing=cur[0]
            if old_signing: self.signing_to_master.pop(old_signing,None)
            if not rev: self.signing_to_master[signing]=master
            self.map[master]=(signing,seq)
        self.seq+=1
        return "accepted"
    def _evict(self):
        while len(self.untrusted)>self.max_untrusted and self.order:
            k=self.order.popleft()
            if k not in self.untrusted: continue
            self.untrusted.discard(k)
            ent=self.map.pop(k,None)
            if ent and not revoked_seq(ent[1]) and ent[0]:
                self.signing_to_master.pop(ent[0],None)
            self.seq+=1
    def promote(self,pk): self.untrusted.discard(pk)
    def get_signing(self,pk):
        e=self.map.get(pk)
        return e[0] if e and not revoked_seq(e[1]) else None
    def is_revoked(self,pk):
        e=self.map.get(pk); return bool(e and revoked_seq(e[1]))

def list_threshold(n_publishers, configured=None):
    if configured is not None: return configured
    return 1 if n_publishers < 3 else n_publishers//2 + 1

def calculate_quorum(unl, effective, publishers=0, threshold=1, unavailable=0, minimum=None):
    if minimum: return minimum
    if publishers:
        err=min(threshold, publishers-threshold+1)
        if unavailable >= err: return math.inf  # numeric_limits<size_t>::max()
    return max(math.ceil(effective*0.67), math.ceil(unl*0.6))

def verify_list(configured, revoked, signing_key, manifest_disp, blob_sig_ok,
                fields_ok, seq, cur_seq, valid_from, valid_until, now,
                max_seq=None, remaining=None):
    """Mirror ValidatorList::verify check order (abstracted signatures)."""
    if not configured: return "untrusted"
    if revoked or not signing_key or manifest_disp=="invalid": return "untrusted"
    if not blob_sig_ok: return "invalid"
    if not fields_ok: return "invalid"
    if valid_until <= valid_from: return "invalid"
    if seq < cur_seq: return "stale"
    if seq == cur_seq: return "same_sequence"
    if valid_until <= now: return "expired"
    if valid_from > now:
        remaining=remaining or {}
        if (max_seq is None or seq > max_seq or
            (seq not in remaining and valid_from < remaining[max_seq])):
            return "pending"
        return "known_sequence"
    return "accepted"

def parse_blobs(version, body):
    if version==1:
        if not isinstance(body.get("blob"),str) or not isinstance(body.get("signature"),str) \
           or "blobs_v2" in body: return []
        return [(body["blob"],body["signature"],None)]
    # v2 and default in parseBlobs; version itself gated in applyLists
    blobs=body.get("blobs_v2")
    if not isinstance(blobs,list) or len(blobs)>MAX_BLOBS \
       or "blob" in body or "signature" in body: return []
    out=[]
    for b in blobs:
        if not isinstance(b,dict) or not isinstance(b.get("signature"),str) \
           or not isinstance(b.get("blob"),str): return []
        if "manifest" in b and not isinstance(b["manifest"],str): return []
        out.append((b["blob"],b["signature"],b.get("manifest")))
    return out

def apply_lists_version_ok(v): return v in SUPPORTED_VERSIONS

def trusted_set(listings, threshold, revoked_keys):
    return {k for k,c in listings.items() if c>=threshold and k not in revoked_keys}

def negative_unl_effect(trusted, negative, seen):
    eff=len(trusted)-sum(1 for k in trusted if k in negative)
    seen_n=len(seen)-sum(1 for k in seen if k in negative)
    return eff, seen_n

def cleanup_remaining(remaining, current_seq):
    """remaining: dict seq->validFrom; erase seq<=current or superseded."""
    seqs=sorted(remaining); out=dict(remaining)
    for i,s in enumerate(seqs):
        nxt=seqs[i+1] if i+1<len(seqs) else None
        if s<=current_seq or (nxt is not None and remaining[nxt]<=remaining[s]):
            out.pop(s,None)
    return out

def rotate_pending(remaining, close_time):
    """Return (chosen_seq or None, remaining_after). Last ready candidate wins."""
    ready=[s for s in sorted(remaining) if remaining[s][0]<=close_time]
    if not ready: return None, dict(remaining)
    chosen=ready[-1]
    return chosen, {s:v for s,v in remaining.items() if s>chosen}

def broadcast_gate(best_disp, status, has_publisher, has_max_seq):
    return (DISP[best_disp]<=DISP["known_sequence"]
            and PSTATUS[status]<=PSTATUS["expired"]
            and has_publisher and has_max_seq)

def clear_unl_blocked(best_disp, statuses):
    return best_disp=="accepted" and all(s=="available" for s in statuses)

def refresh_clamp(minutes): return max(1, min(minutes, 24*60))

CASES=[]
def case(name, fn): CASES.append((name,fn))

# manifest deserialize / verify (10)
case("manifest-regular-accepted", lambda: deserialize_manifest({"master":"M","master_sig":1,"sequence":1,"signing":"S","signing_sig":1}))
case("manifest-missing-master-sig-rejected", lambda: not deserialize_manifest({"master":"M","sequence":1,"signing":"S","signing_sig":1}))
case("manifest-version-nonzero-rejected", lambda: not deserialize_manifest({"master":"M","master_sig":1,"sequence":1,"version":1,"signing":"S","signing_sig":1}))
case("manifest-bad-domain-rejected", lambda: not deserialize_manifest({"master":"M","master_sig":1,"sequence":1,"signing":"S","signing_sig":1,"domain":"x","domain_ok":False}))
case("manifest-revocation-no-signing-accepted", lambda: deserialize_manifest({"master":"M","master_sig":1,"sequence":MAX_U32}))
case("manifest-revocation-with-signing-rejected", lambda: not deserialize_manifest({"master":"M","master_sig":1,"sequence":MAX_U32,"signing":"S","signing_sig":1}))
case("manifest-regular-missing-signing-rejected", lambda: not deserialize_manifest({"master":"M","master_sig":1,"sequence":1}))
case("manifest-signing-equals-master-rejected", lambda: not deserialize_manifest({"master":"M","master_sig":1,"sequence":1,"signing":"M","signing_sig":1}))
case("manifest-verify-both-sigs", lambda: verify_manifest(1,"S",True,True) and not verify_manifest(1,"S",False,True) and not verify_manifest(1,"S",True,False))
case("manifest-verify-revoked-master-sig-only", lambda: verify_manifest(MAX_U32,None,False,True) and not verify_manifest(MAX_U32,None,False,False))

# manifest cache (12)
def cache_seq():
    c=ManifestCache(); a=c.apply("M","S1",1); b=c.apply("M","S2",1); d=c.apply("M","S2",2)
    return a=="accepted" and b=="stale" and d=="accepted" and c.get_signing("M")=="S2"
case("cache-stale-equal-sequence", cache_seq)
case("cache-invalid-signature", lambda: ManifestCache().apply("M","S",1,sig_ok=False)=="invalid")
def bad_master():
    c=ManifestCache(); c.apply("M1","S1",1); return c.apply("S1","S2",1)=="badMasterKey"
case("cache-master-used-as-ephemeral", bad_master)
def bad_eph():
    c=ManifestCache(); c.apply("M1","S1",1); return c.apply("M2","S1",1)=="badEphemeralKey"
case("cache-ephemeral-reused", bad_eph)
def bad_eph2():
    c=ManifestCache(); c.apply("M1","S1",1); return c.apply("M2","M1",1)=="badEphemeralKey"
case("cache-ephemeral-is-master", bad_eph2)
case("cache-capped-zero-capacity", lambda: ManifestCache(0).apply("M","S",1,capped=True)=="untrustedCapacity")
case("cache-uncapped-bypasses-zero", lambda: ManifestCache(0).apply("M","S",1,capped=False)=="accepted")
def evict():
    c=ManifestCache(2)
    for i in range(3): c.apply(f"M{i}",f"S{i}",1)
    return "M0" not in c.map and len(c.untrusted)==2 and "S0" not in c.signing_to_master
case("cache-eviction-oldest-untrusted", evict)
def promote():
    c=ManifestCache(1); c.apply("M0","S0",1); c.promote("M0"); c.apply("M1","S1",1)
    return "M0" in c.map and "M1" in c.map
case("cache-promote-frees-slot", promote)
def revoke_cache():
    c=ManifestCache(); c.apply("M","S",1); r=c.apply("M",None,MAX_U32)
    return r=="accepted" and c.is_revoked("M") and c.get_signing("M") is None
case("cache-revocation-supersedes", revoke_cache)
def after_revoke():
    c=ManifestCache(); c.apply("M",None,MAX_U32); return c.apply("M","S",5)=="stale"
case("cache-nothing-supersedes-revocation", after_revoke)
case("cache-default-max-untrusted-1000", lambda: DEFAULT_MAX_UNTRUSTED==1000)

# publisher-list verify disposition (14)
V=lambda **kw: verify_list(**{**dict(configured=True,revoked=False,signing_key="S",
    manifest_disp="accepted",blob_sig_ok=True,fields_ok=True,seq=5,cur_seq=4,
    valid_from=90,valid_until=200,now=100),**kw})
case("vl-accepted", lambda: V()=="accepted")
case("vl-untrusted-publisher", lambda: V(configured=False)=="untrusted")
case("vl-revoked-publisher-untrusted", lambda: V(revoked=True)=="untrusted")
case("vl-no-signing-key-untrusted", lambda: V(signing_key=None)=="untrusted")
case("vl-invalid-manifest-untrusted", lambda: V(manifest_disp="invalid")=="untrusted")
case("vl-bad-blob-signature-invalid", lambda: V(blob_sig_ok=False)=="invalid")
case("vl-missing-fields-invalid", lambda: V(fields_ok=False)=="invalid")
case("vl-expiration-not-after-effective-invalid", lambda: V(valid_from=200,valid_until=200)=="invalid")
case("vl-stale-sequence", lambda: V(seq=3)=="stale")
case("vl-same-sequence", lambda: V(seq=4)=="same_sequence")
case("vl-expired", lambda: V(valid_until=100)=="expired")
case("vl-pending-first-seen", lambda: V(valid_from=150,max_seq=None)=="pending")
case("vl-pending-newer-than-max", lambda: V(valid_from=150,seq=9,max_seq=7,remaining={7:140})=="pending")
case("vl-known-sequence", lambda: V(valid_from=150,seq=6,max_seq=7,remaining={6:150,7:140})=="known_sequence")

# parse / version / threshold (8)
case("parse-v1-single", lambda: len(parse_blobs(1,{"blob":"b","signature":"s"}))==1)
case("parse-v1-with-v2-field-malformed", lambda: parse_blobs(1,{"blob":"b","signature":"s","blobs_v2":[]})==[])
case("parse-v2-five-blobs-ok", lambda: len(parse_blobs(2,{"blobs_v2":[{"blob":"b","signature":"s"}]*5}))==5)
case("parse-v2-six-blobs-malformed", lambda: parse_blobs(2,{"blobs_v2":[{"blob":"b","signature":"s"}]*6})==[])
case("parse-v2-with-v1-field-malformed", lambda: parse_blobs(2,{"blob":"b","blobs_v2":[{"blob":"b","signature":"s"}]})==[])
case("apply-lists-supported-versions", lambda: apply_lists_version_ok(1) and apply_lists_version_ok(2) and not apply_lists_version_ok(3) and not apply_lists_version_ok(0))
case("threshold-small-publisher-counts", lambda: [list_threshold(n) for n in (0,1,2)]==[1,1,1])
case("threshold-majority", lambda: [list_threshold(n) for n in (3,4,5,6)]==[2,3,3,4] and list_threshold(5,configured=2)==2)

# quorum (7)
case("quorum-67pct-of-100", lambda: calculate_quorum(100,100)==67)
case("quorum-ceiling", lambda: calculate_quorum(35,35)==24)  # ceil(23.45)
case("quorum-negative-unl-60pct-floor", lambda: calculate_quorum(100,50)==60)
case("quorum-minimum-override", lambda: calculate_quorum(100,100,minimum=3)==3)
case("quorum-disabled-unavailable-at-threshold", lambda: calculate_quorum(35,35,publishers=5,threshold=3,unavailable=3)==math.inf)
case("quorum-enabled-below-error-threshold", lambda: calculate_quorum(35,35,publishers=5,threshold=3,unavailable=2)==24)
case("quorum-error-threshold-other-side", lambda: calculate_quorum(35,35,publishers=5,threshold=1,unavailable=1)==math.inf)

# trusted set / negative UNL / pending / broadcast / refresh (9)
case("trusted-meets-threshold-not-revoked", lambda: trusted_set({"A":3,"B":2,"C":5},3,{"C"})=={"A"})
case("negative-unl-effective-and-seen", lambda: negative_unl_effect({"A","B","C"},{"B"},{"A","B"})==(2,1))
case("cleanup-remaining-superseded", lambda: cleanup_remaining({5:100,6:90,7:120},4)=={6:90,7:120})
case("cleanup-remaining-at-or-below-current", lambda: cleanup_remaining({3:50,4:60,5:70},4)=={5:70})
case("rotate-last-ready-pending", lambda: rotate_pending({5:(90,200),6:(95,200),7:(150,300)},100)==(6,{7:(150,300)}))
case("rotate-none-ready", lambda: rotate_pending({5:(150,300)},100)==(None,{5:(150,300)}))
case("broadcast-gate-known-sequence-expired-status", lambda: broadcast_gate("known_sequence","expired",True,True) and not broadcast_gate("stale","available",True,True))
case("clear-unl-blocked-all-available", lambda: clear_unl_blocked("accepted",["available","available"]) and not clear_unl_blocked("accepted",["available","expired"]) and not clear_unl_blocked("expired",["available"]))
case("refresh-interval-clamp", lambda: (refresh_clamp(0),refresh_clamp(5),refresh_clamp(99999))==(1,5,1440))

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--json-out"); ap.add_argument("--log-out")
    args=ap.parse_args(); results=[]; lines=[]
    lines.append("synthetic validatorlist harness: stdlib model, does NOT execute postfiatd")
    for name,fn in CASES:
        try: ok=bool(fn())
        except Exception as exc: ok,name=False,f"{name} (error: {exc})"
        results.append({"case":name,"pass":ok})
        lines.append(f"{'PASS' if ok else 'FAIL'} {name}")
    passed=sum(r["pass"] for r in results)
    digest=hashlib.sha256(json.dumps(results,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    lines.append(f"passed {passed}/{len(results)}")
    lines.append(f"digest sha256:{digest}")
    payload={"harness":"synthetic-stdlib-model","executes_postfiatd":False,
             "passed":passed,"total":len(results),"digest_sha256":digest,"results":results}
    log="\n".join(lines)+"\n"; sys.stdout.write(log)
    if args.json_out:
        with open(args.json_out,"w") as f: json.dump(payload,f,indent=2,sort_keys=True); f.write("\n")
    if args.log_out:
        with open(args.log_out,"w") as f: f.write(log)
    return 0 if passed==len(results) else 1
if __name__=="__main__": raise SystemExit(main())
