#!/usr/bin/env python3
"""Find AWS IAM privilege escalation paths in policies. Standard library only, offline.

Input, any of:
  * the output of `aws iam get-account-authorization-details` (every user, group and role)
  * one or more policy documents (JSON), treated as the permissions of a single principal

Usage:
  python3 iam_privesc.py gaad.json
  python3 iam_privesc.py policy1.json policy2.json
  python3 iam_privesc.py gaad.json --principal alice --json
  python3 iam_privesc.py gaad.json --all        # also list principals with no findings

It evaluates Allow and Deny, Action and NotAction, wildcards, resource constraints and the
simple date conditions it can decide, then matches the effective permissions against known
escalation paths (see references/privesc-paths.md). It never calls AWS.

Statuses:
  ADMIN    the principal already has Action "*" on Resource "*"
  PRIVESC  every action a path needs is allowed on any resource, with no condition
  REVIEW   the path is possible, but an action is limited to some resources, has a
           condition the script can't decide, or is partly denied; check by hand
"""
import argparse, fnmatch, json, sys
from datetime import datetime, timezone
from urllib.parse import unquote

# id, title, required actions (each item is a set of alternatives; one of them is enough)
PATHS = [
    ("iam-CreatePolicyVersion", "Create a new default version of a managed policy", [["iam:CreatePolicyVersion"]]),
    ("iam-SetDefaultPolicyVersion", "Switch a managed policy to an older, more permissive version", [["iam:SetDefaultPolicyVersion"]]),
    ("iam-CreateAccessKey", "Create access keys for another user", [["iam:CreateAccessKey"]]),
    ("iam-CreateLoginProfile", "Set a console password on a user that has none", [["iam:CreateLoginProfile"]]),
    ("iam-UpdateLoginProfile", "Change another user's console password", [["iam:UpdateLoginProfile"]]),
    ("iam-AttachUserPolicy", "Attach AdministratorAccess to yourself", [["iam:AttachUserPolicy"]]),
    ("iam-AttachGroupPolicy", "Attach AdministratorAccess to a group you are in", [["iam:AttachGroupPolicy"]]),
    ("iam-AttachRolePolicy", "Attach AdministratorAccess to a role you can assume", [["iam:AttachRolePolicy"]]),
    ("iam-PutUserPolicy", "Write an admin inline policy on yourself", [["iam:PutUserPolicy"]]),
    ("iam-PutGroupPolicy", "Write an admin inline policy on a group you are in", [["iam:PutGroupPolicy"]]),
    ("iam-PutRolePolicy", "Write an admin inline policy on a role you can assume", [["iam:PutRolePolicy"]]),
    ("iam-AddUserToGroup", "Add yourself to a more privileged group", [["iam:AddUserToGroup"]]),
    ("iam-UpdateAssumeRolePolicy", "Rewrite a privileged role's trust policy, then assume it",
     [["iam:UpdateAssumeRolePolicy"], ["sts:AssumeRole"]]),
    ("ec2-PassRole-RunInstances", "Launch an EC2 instance with a privileged instance profile",
     [["iam:PassRole"], ["ec2:RunInstances"]]),
    ("lambda-PassRole-Invoke", "Create a Lambda with a privileged role and invoke it",
     [["iam:PassRole"], ["lambda:CreateFunction"], ["lambda:InvokeFunction"]]),
    ("lambda-PassRole-EventSource", "Create a Lambda with a privileged role and trigger it from an event source",
     [["iam:PassRole"], ["lambda:CreateFunction"], ["lambda:CreateEventSourceMapping"]]),
    ("lambda-UpdateFunctionCode", "Replace the code of an existing Lambda that has a privileged role",
     [["lambda:UpdateFunctionCode"]]),
    ("glue-PassRole-CreateDevEndpoint", "Create a Glue dev endpoint with a privileged role and SSH in",
     [["iam:PassRole"], ["glue:CreateDevEndpoint"]]),
    ("glue-UpdateDevEndpoint", "Add your SSH key to an existing Glue dev endpoint", [["glue:UpdateDevEndpoint"]]),
    ("cloudformation-PassRole-CreateStack", "Create a CloudFormation stack that runs as a privileged role",
     [["iam:PassRole"], ["cloudformation:CreateStack"]]),
    ("cloudformation-UpdateStack", "Update an existing stack that runs as a privileged service role",
     [["cloudformation:UpdateStack"]]),
    ("datapipeline-PassRole-CreatePipeline", "Create a Data Pipeline that runs commands as a privileged role",
     [["iam:PassRole"], ["datapipeline:CreatePipeline"], ["datapipeline:PutPipelineDefinition"]]),
    ("codebuild-PassRole-CreateProject", "Create a CodeBuild project with a privileged role and run a build",
     [["iam:PassRole"], ["codebuild:CreateProject"], ["codebuild:StartBuild", "codebuild:StartBuildBatch"]]),
    ("sagemaker-PassRole-CreateNotebook", "Create a SageMaker notebook with a privileged role and open it",
     [["iam:PassRole"], ["sagemaker:CreateNotebookInstance"], ["sagemaker:CreatePresignedNotebookInstanceUrl"]]),
    ("sagemaker-CreatePresignedNotebookUrl", "Open an existing SageMaker notebook and use its role",
     [["sagemaker:CreatePresignedNotebookInstanceUrl"]]),
    ("sagemaker-PassRole-CreateProcessingJob", "Run a SageMaker processing job as a privileged role",
     [["iam:PassRole"], ["sagemaker:CreateProcessingJob"]]),
    ("sagemaker-PassRole-CreateTrainingJob", "Run a SageMaker training job as a privileged role",
     [["iam:PassRole"], ["sagemaker:CreateTrainingJob"]]),
    ("ssm-SendCommand", "Run commands on EC2 instances and read their role credentials", [["ssm:SendCommand"]]),
    ("ssm-StartSession", "Open a shell on EC2 instances and read their role credentials", [["ssm:StartSession"]]),
    ("ec2-InstanceConnect", "Push an SSH key to an EC2 instance and read its role credentials",
     [["ec2-instance-connect:SendSSHPublicKey", "ec2-instance-connect:SendSerialConsoleSSHPublicKey"]]),
]
TITLES = {p[0]: p[1] for p in PATHS}


def as_list(v):
    return v if isinstance(v, list) else [] if v is None else [v]


def load_doc(doc):
    if isinstance(doc, str):
        doc = json.loads(unquote(doc))
    return [s for s in as_list(doc.get("Statement")) if isinstance(s, dict)]


def match(pattern, action):
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def date_condition(cond, now, ctx=None):
    """True if always satisfied, False if never, None if the script can't decide.
    Decides date checks on aws:CurrentTime / aws:TokenIssueTime, and StringEquals /
    StringLike on keys given in ctx (used for iam:PassedToService)."""
    verdict = True
    ctx = {k.lower(): v for k, v in (ctx or {}).items()}
    for op, kv in cond.items():
        base = op.replace("IfExists", "")
        if base in ("StringEquals", "StringLike") and all(k.lower() in ctx for k in kv):
            for key, vals in kv.items():
                have = ctx[key.lower()]
                ok = any((fnmatch.fnmatchcase(have, v) if base == "StringLike" else have == v) for v in as_list(vals))
                if not ok:
                    return False
            continue
        if base not in ("DateGreaterThan", "DateGreaterThanEquals", "DateLessThan", "DateLessThanEquals"):
            return None
        for key, vals in kv.items():
            if key.lower() not in ("aws:currenttime", "aws:tokenissuetime"):
                return None
            try:
                t = datetime.fromisoformat(as_list(vals)[0].replace("Z", "+00:00"))
            except (ValueError, IndexError):
                return None
            if t > now:
                return None  # depends on when the request is made
            if base.startswith("DateLessThan"):
                verdict = False  # a time in the past: the request time is never before it
    return verdict


def statement_covers(st, action):
    if "Action" in st:
        return any(match(p, action) for p in as_list(st["Action"]))
    if "NotAction" in st:
        return not any(match(p, action) for p in as_list(st["NotAction"]))
    return False


def aws_owned(resource):
    return resource.lower().startswith("arn:aws:iam::aws:")


# Actions that only hurt when aimed at someone else. Scoped to the caller's own user
# (the AWS-documented self-service pattern) they are not an escalation path.
SELF_SAFE = {"iam:createaccesskey", "iam:createloginprofile", "iam:updateloginprofile"}


def self_only(action, resources):
    return action.lower() in SELF_SAFE and resources and all(
        r.lower().endswith(":user/${aws:username}") for r in resources)


def evaluate(statements, action, now):
    """Return (state, evidence). state: 'yes', 'review' or None (not allowed)."""
    allows, denies, notes = [], [], []
    for src, st in statements:
        if not statement_covers(st, action):
            continue
        cond = st.get("Condition")
        decided = date_condition(cond, now) if cond else True
        if decided is False:
            continue
        res = as_list(st.get("Resource"))
        any_res = "NotResource" not in st and "*" in res
        if st.get("Effect") == "Deny":
            if any_res and decided is True:
                return None, [f"denied by {src}"]
            denies.append(src)
            continue
        if st.get("Effect") != "Allow":
            continue
        if "NotResource" not in st and res and all(aws_owned(r) for r in res):
            continue  # AWS-managed resources can't be changed by the account
        if "NotResource" not in st and self_only(action, res):
            continue
        if any_res and decided is True:
            allows.append((True, src))
        else:
            why = []
            if decided is None:
                why.append("condition " + json.dumps(cond, separators=(",", ":")))
            if "NotResource" in st:
                why.append("NotResource " + ", ".join(as_list(st["NotResource"])))
            elif not any_res:
                why.append("resources " + ", ".join(res))
            why = "; ".join(why)
            allows.append((False, f"{src} ({why})"))
    if not allows:
        return None, []
    full = [s for ok, s in allows if ok]
    if full and not denies:
        return "yes", full[:1]
    notes = [s for ok, s in allows if not ok] + [f"partly denied by {d}" for d in denies]
    return "review", (full[:1] + notes)


def passable(statements, role_arn, service, now):
    """Can these statements pass role_arn to service? True, False or None (can't decide)."""
    ctx = {"iam:PassedToService": service}
    allowed, unsure = False, False
    for src, st in statements:
        if not statement_covers(st, "iam:PassRole"):
            continue
        if "NotResource" in st:
            hit = not any(fnmatch.fnmatchcase(role_arn, r) for r in as_list(st["NotResource"]))
        else:
            hit = any(fnmatch.fnmatchcase(role_arn, r) for r in as_list(st.get("Resource")))
        if not hit:
            continue
        d = date_condition(st["Condition"], now, ctx) if st.get("Condition") else True
        if d is False:
            continue
        if st.get("Effect") == "Deny":
            if d is True:
                return False
            unsure = True
        elif st.get("Effect") == "Allow":
            if d is True:
                allowed = True
            else:
                unsure = True
    if allowed and not unsure:
        return True
    return None if (allowed or unsure) else False


# Paths that end in a role assumed by a service: the service principal that must trust it.
PATH_SERVICE = {
    "ec2-PassRole-RunInstances": "ec2", "lambda-PassRole-Invoke": "lambda", "lambda-PassRole-EventSource": "lambda",
    "lambda-UpdateFunctionCode": "lambda", "glue-PassRole-CreateDevEndpoint": "glue", "glue-UpdateDevEndpoint": "glue",
    "cloudformation-PassRole-CreateStack": "cloudformation", "cloudformation-UpdateStack": "cloudformation",
    "datapipeline-PassRole-CreatePipeline": "datapipeline", "codebuild-PassRole-CreateProject": "codebuild",
    "sagemaker-PassRole-CreateNotebook": "sagemaker", "sagemaker-CreatePresignedNotebookUrl": "sagemaker",
    "sagemaker-PassRole-CreateProcessingJob": "sagemaker", "sagemaker-PassRole-CreateTrainingJob": "sagemaker",
    "ssm-SendCommand": "ec2", "ssm-StartSession": "ec2", "ec2-InstanceConnect": "ec2",
}


def trusted_services(trust_doc):
    out = set()
    for st in load_doc(trust_doc) if trust_doc else []:
        if st.get("Effect") == "Allow" and isinstance(st.get("Principal"), dict):
            out |= {s.split(".")[0].lower() for s in as_list(st["Principal"].get("Service"))}
    return out


def check_targets(principals, findings, now):
    """With a whole-account export, check that a privileged role exists for each
    service path (and, for PassRole paths, that the principal may pass it)."""
    roles = [p for p in principals if p[0] == "role"]
    strong = {p[2] for p in roles if any(f["status"] in ("ADMIN", "PRIVESC") for f in findings[(p[0], p[1])])}
    by_service = {}
    for r in roles:
        for svc in trusted_services(r[4] if len(r) > 4 else None):
            by_service.setdefault(svc, []).append(r)
    for p in principals:
        for f in findings[(p[0], p[1])]:
            svc = PATH_SERVICE.get(f["path"])
            if not svc:
                continue
            cands = by_service.get(svc, [])
            good = [r for r in cands if r[2] in strong and r[2] != p[2]]
            if not cands:
                f["status"], note = "REVIEW", f"no role in the export trusts {svc}.amazonaws.com"
            elif not good:
                f["status"], note = "REVIEW", f"roles trusting {svc}.amazonaws.com have no escalation of their own"
            elif "PassRole" in f["path"]:
                verdicts = {r[1]: passable(p[3], r[2], f"{svc}.amazonaws.com", now) for r in good}
                yes = [n for n, v in verdicts.items() if v is True]
                maybe = [n for n, v in verdicts.items() if v is None]
                if yes:
                    f["status"], note = "PRIVESC", "can pass privileged role " + ", ".join(yes)
                elif maybe:
                    f["status"], note = "REVIEW", "may be able to pass privileged role " + ", ".join(maybe)
                else:
                    f["status"], note = "REVIEW", "PassRole scope excludes every privileged role trusting " + svc
            else:
                note = f"needs an existing {svc} resource using privileged role " + ", ".join(r[1] for r in good)
            f["evidence"]["target"] = [note]


def is_admin(statements, now):
    state, ev = evaluate(statements, "*", now)
    if state != "yes":
        return False
    # "*" only counts if an Allow literally grants Action "*" (not iam:* etc.)
    return any(st.get("Effect") == "Allow" and "*" in as_list(st.get("Action")) and "*" in as_list(st.get("Resource"))
               and not st.get("Condition") for _, st in statements)


def analyse(statements, now):
    if is_admin(statements, now):
        return [{"path": "admin", "title": "Already has Action * on Resource *", "status": "ADMIN", "evidence": {}}]
    out = []
    for pid, title, needs in PATHS:
        status, evidence = "PRIVESC", {}
        for alternatives in needs:
            best = None
            for a in alternatives:
                state, ev = evaluate(statements, a, now)
                if state == "yes":
                    best = (state, a, ev)
                    break
                if state == "review" and best is None:
                    best = (state, a, ev)
            if best is None:
                status = None
                break
            if best[0] == "review":
                status = "REVIEW"
            evidence[best[1]] = best[2]
        if status:
            out.append({"path": pid, "title": title, "status": status, "evidence": evidence})
    return out


def principals_from_gaad(g):
    pols = {}
    for p in g.get("Policies", []):
        doc = next((v["Document"] for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None)
        if doc is not None:
            pols[p["Arn"]] = (p.get("PolicyName", p["Arn"]), load_doc(doc))

    def managed(attached):
        out = []
        for a in attached:
            name, sts = pols.get(a["PolicyArn"], (a.get("PolicyName"), None))
            if sts is None:
                out.append((f"managed policy {name} (document not in the input)", None))
            else:
                out += [(f"managed policy {name}", s) for s in sts]
        return out

    def inline(lst, key):
        return [(f"inline policy {p.get('PolicyName')}", s) for p in lst for s in load_doc(p[key])]

    groups = {g_["GroupName"]: managed(g_.get("AttachedManagedPolicies", [])) + inline(g_.get("GroupPolicyList", []), "PolicyDocument")
              for g_ in g.get("GroupDetailList", [])}
    result = []
    for u in g.get("UserDetailList", []):
        sts = managed(u.get("AttachedManagedPolicies", [])) + inline(u.get("UserPolicyList", []), "PolicyDocument")
        for gn in u.get("GroupList", []):
            sts += [(f"group {gn}: {src}", s) for src, s in groups.get(gn, [])]
        result.append(("user", u["UserName"], u.get("Arn", ""), sts))
    for r in g.get("RoleDetailList", []):
        sts = managed(r.get("AttachedManagedPolicies", [])) + inline(r.get("RolePolicyList", []), "PolicyDocument")
        result.append(("role", r["RoleName"], r.get("Arn", ""), sts, r.get("AssumeRolePolicyDocument")))
    missing = sorted({src for p in result for src, s in p[3] if s is None})
    result = [(p[0], p[1], p[2], [(src, s) for src, s in p[3] if s is not None]) + tuple(p[4:]) for p in result]
    return result, missing


def trust_chains(principals, findings, now):
    """Roles reachable by direct trust (the trust policy names the principal's ARN) or by
    sts:AssumeRole when the trust policy names the account root."""
    roles = {p[2]: p for p in principals if p[0] == "role"}
    strong = {p[2] for p in principals if any(f["status"] in ("ADMIN", "PRIVESC") for f in findings[(p[0], p[1])])}
    edges = {}
    for arn, r in roles.items():
        trust = load_doc(r[4]) if len(r) > 4 and r[4] else []
        for st in trust:
            if st.get("Effect") != "Allow":
                continue
            prin = as_list((st.get("Principal") or {}).get("AWS")) if isinstance(st.get("Principal"), dict) else as_list(st.get("Principal"))
            for p in principals:
                if p[2] in prin:
                    edges.setdefault(p[2], set()).add(arn)
                elif any(x.endswith(":root") and x.split(":")[4] == p[2].split(":")[4] for x in prin if x.count(":") >= 5):
                    st_ok, _ = evaluate(p[3], "sts:AssumeRole", now)
                    if st_ok:
                        edges.setdefault(p[2], set()).add(arn)
    chains = {}
    for p in principals:
        seen, frontier, path = {p[2]}, [(p[2], [])], None
        while frontier and not path:
            nxt = []
            for node, trail in frontier:
                for t in sorted(edges.get(node, ())):
                    if t in seen:
                        continue
                    seen.add(t)
                    if t in strong:
                        path = trail + [t]
                        break
                    nxt.append((t, trail + [t]))
                if path:
                    break
            frontier = nxt
        if path and p[2] not in strong:
            chains[(p[0], p[1])] = [roles[a][1] for a in path]
    return chains


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+")
    ap.add_argument("--principal", help="only this user or role name")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--all", action="store_true", help="also list principals with no findings")
    a = ap.parse_args()
    now = datetime.now(timezone.utc)

    docs = []
    for f in a.files:
        try:
            with open(f) as fh:
                docs.append((f, json.load(fh)))
        except (OSError, ValueError) as e:
            sys.exit(f"error: can't read {f}: {e}")
    missing = []
    if len(docs) == 1 and "UserDetailList" in docs[0][1]:
        principals, missing = principals_from_gaad(docs[0][1])
    else:
        sts = []
        for f, d in docs:
            if "Statement" not in d:
                sys.exit(f"error: {f} is neither a policy document nor get-account-authorization-details output")
            sts += [(f, s) for s in load_doc(d)]
        principals = [("policy", "(the policies given)", "", sts)]

    findings = {(p[0], p[1]): analyse(p[3], now) for p in principals}
    if principals and principals[0][0] != "policy":
        check_targets(principals, findings, now)
    chains = trust_chains(principals, findings, now)
    report = []
    for p in principals:
        if a.principal and p[1] != a.principal:
            continue
        f = findings[(p[0], p[1])]
        c = chains.get((p[0], p[1]))
        if f or c or a.all:
            svc = sorted(trusted_services(p[4])) if len(p) > 4 and p[4] else []
            report.append({"type": p[0], "name": p[1], "arn": p[2], "findings": f, "assume_chain": c,
                           "trusted_services": svc})

    if a.json:
        json.dump({"principals": report, "missing_policy_documents": missing}, sys.stdout, indent=2)
        print()
        return
    n = sum(1 for r in report if r["findings"] or r["assume_chain"])
    print(f"{len(principals)} principal(s) checked, {n} with an escalation path\n")
    for r in report:
        trust = f" (assumable by services: {', '.join(r['trusted_services'])})" if r["trusted_services"] else ""
        print(f"## {r['type']} {r['name']}{trust}")
        if not r["findings"] and not r["assume_chain"]:
            print("  no escalation path found\n")
            continue
        for f in r["findings"]:
            print(f"  [{f['status']}] {f['path']}: {f['title']}")
            for act, ev in f["evidence"].items():
                print(f"      {act}: {'; '.join(ev)}")
        if r["assume_chain"]:
            print(f"  [CHAIN] can assume {' -> '.join(r['assume_chain'])}, which has an escalation path or admin")
        print()
    if missing:
        print("Not analysed (policy document missing from the input): " + ", ".join(missing))


if __name__ == "__main__":
    main()
