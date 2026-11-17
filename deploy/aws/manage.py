"""Deploy, start, stop and remove the POC on AWS (Phase 5).

Run from the repository root:
    python deploy/aws/manage.py check        tools installed and AWS sign-in working?
    python deploy/aws/manage.py plan         show what "up" would create (changes nothing)
    python deploy/aws/manage.py up           build and push images, then create or update everything
    python deploy/aws/manage.py load-data    load the Synthea members into the cloud HAPI (once)
    python deploy/aws/manage.py add-member <patient-id> <email>
                                             create a sign-in for one member (Cognito emails a temporary password)
    python deploy/aws/manage.py status       what is running, and the URLs
    python deploy/aws/manage.py stop         stop the containers and the database (saves money)
    python deploy/aws/manage.py start        start them again
    python deploy/aws/manage.py down         delete everything in AWS

"up" and "down" show Terraform's plan and wait for you to type "yes".
"plan" only shows what "up" would create; it changes nothing.

Credentials: sign in with the AWS CLI ("aws login", "aws configure sso" or
"aws configure"). Terraform can't read every kind of CLI sign-in, so this script
lets Terraform fetch fresh credentials from the CLI as needed (see
share_cli_credentials). They are never printed or written to disk. The script
never sees any member's password.
"""
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
IMAGE_TAG = "latest"
# "up --yes" skips Terraform's typed confirmation (for running without a terminal).
# Without it, Terraform shows the plan and waits for you to type "yes".
AUTO_APPROVE = ["-auto-approve"] if "--yes" in sys.argv else []


def run(*cmd, capture=False, check=True, cwd=ROOT, **kwargs):
    """Run a command, showing it first. Returns stdout when capture=True."""
    print("$", " ".join(cmd), flush=True)
    result = subprocess.run(cmd, cwd=cwd, text=True, capture_output=capture, **kwargs)
    if check and result.returncode != 0:
        if capture:
            print(result.stdout, result.stderr, sep="\n")
        sys.exit(f"Command failed with exit code {result.returncode}.")
    return result.stdout if capture else result.returncode


BRIDGE_PROFILE = "fhir-poc-cli-bridge"
BRIDGE_VARS = ("AWS_CONFIG_FILE", "AWS_PROFILE", "FHIR_POC_BRIDGE", "FHIR_POC_ORIG_PROFILE")


def share_cli_credentials():
    """Let Terraform use the AWS CLI's sign-in, whatever kind it is.

    Terraform can't read every kind of CLI sign-in (such as "aws login"), and the
    short-lived credentials those give out expire after about 15 minutes, which is
    shorter than a deploy. So we point Terraform (and the CLI calls below) at a
    tiny profile whose `credential_process` asks the CLI for fresh credentials
    whenever the old ones run out. The credentials pass straight from the CLI to
    Terraform: they are never printed or written to disk. The profile file only
    contains the command, and lives in the git-ignored .terraform folder.
    """
    if os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("FHIR_POC_BRIDGE"):
        return      # credentials already provided, or bridge already set up
    test = subprocess.run(["aws", "configure", "export-credentials", "--format", "process"],
                          capture_output=True, text=True)
    if test.returncode != 0:
        sys.exit("Could not read your AWS CLI sign-in. Run 'aws login' (or 'aws configure') again.")
    config = os.path.join(HERE, ".terraform", "aws-cli-bridge.config")
    os.makedirs(os.path.dirname(config), exist_ok=True)
    python, script = sys.executable.replace("\\", "/"), os.path.abspath(__file__).replace("\\", "/")
    if " " in python + script:
        # Windows runs credential_process through cmd.exe, which mangles quoted paths,
        # so the paths must not need quotes.
        sys.exit(f"Paths with spaces are not supported here: {python} {script}. "
                 "Move the project or Python to a path without spaces, or use 'aws configure' access keys.")
    with open(config, "w", encoding="utf-8") as f:
        f.write(f"[profile {BRIDGE_PROFILE}]\ncredential_process = {python} {script} _creds\n")
    os.environ["FHIR_POC_ORIG_PROFILE"] = os.environ.get("AWS_PROFILE", "")
    os.environ.update(AWS_CONFIG_FILE=config, AWS_PROFILE=BRIDGE_PROFILE, FHIR_POC_BRIDGE="1")
    print("Using your AWS CLI sign-in (credentials refresh automatically while this runs).")


def print_cli_credentials():
    """The credential_process half of the bridge: called by Terraform or the CLI, never by a person.

    Runs the CLI with your real configuration and hands its answer straight back on stdout.
    """
    env = {k: v for k, v in os.environ.items() if k not in BRIDGE_VARS}
    if os.environ.get("FHIR_POC_ORIG_PROFILE"):
        env["AWS_PROFILE"] = os.environ["FHIR_POC_ORIG_PROFILE"]
    result = subprocess.run(["aws", "configure", "export-credentials", "--format", "process"],
                            env=env, capture_output=True, text=True)
    sys.stdout.write(result.stdout)
    sys.exit(result.returncode)


def succeeds(*cmd) -> bool:
    """True if the command runs and exits 0 (output hidden)."""
    return subprocess.run(cmd, cwd=ROOT, capture_output=True).returncode == 0


def aws(*args, capture=True, check=True):
    out = run("aws", *args, "--region", outputs()["region"], "--output", "json", capture=capture, check=check)
    return json.loads(out) if capture and out and out.strip() else out


_outputs = None


def outputs() -> dict:
    global _outputs
    if _outputs is None:
        raw = run("terraform", "output", "-json", capture=True, cwd=HERE)
        _outputs = {k: v["value"] for k, v in json.loads(raw).items()}
        if not _outputs:
            sys.exit("Nothing is deployed yet. Run: python deploy/aws/manage.py up")
    return _outputs


# ---------------------------------------------------------------- commands

def check():
    for tool in ("aws", "terraform", "docker"):
        if not shutil.which(tool):
            sys.exit(f"{tool} is not installed (or not on PATH: open a new terminal after installing).")
    if not succeeds("docker", "info"):
        sys.exit("Docker is installed but not running. Start Docker Desktop.")
    identity = subprocess.run(["aws", "sts", "get-caller-identity", "--output", "json"], capture_output=True, text=True)
    if identity.returncode != 0:
        sys.exit("The AWS CLI is not signed in. Run 'aws configure' (or 'aws configure sso') first.")
    print(f"Signed in to AWS account {json.loads(identity.stdout)['Account']}.")
    share_cli_credentials()
    for path in ("data/output/fhir", "data/provider/provider-demo.jwks.json", "data/payer/payer-demo.jwks.json"):
        print(f"  {'found  ' if os.path.exists(os.path.join(ROOT, path)) else 'MISSING'} {path}")
    print("Missing key files only mean that demo client won't be registered in the cloud.")


def plan():
    """Show what 'up' would create or change. Read-only."""
    check()
    run("terraform", "init", "-input=false", cwd=HERE)
    run("terraform", "plan", "-input=false", cwd=HERE)


def up():
    check()
    run("terraform", "init", "-input=false", cwd=HERE)
    # 1. The image repositories first, so there is somewhere to push to.
    run("terraform", "apply", "-input=false", *AUTO_APPROVE,
        "-target=aws_ecr_repository.app", "-target=aws_ecr_lifecycle_policy.app", cwd=HERE)
    global _outputs
    _outputs = None
    # After a targeted apply only the repository outputs exist yet, so take the
    # region from the registry address: <account>.dkr.ecr.<region>.amazonaws.com
    repos = outputs()["ecr_repositories"]
    registry = repos["gateway"].split("/")[0]
    region = registry.split(".")[3]

    # 2. Build, then push.
    builds = {
        "gateway": ["docker", "build", "--platform", "linux/amd64", "-t", f"{repos['gateway']}:{IMAGE_TAG}", "gateway"],
        "member-app": ["docker", "build", "--platform", "linux/amd64", "-t", f"{repos['member-app']}:{IMAGE_TAG}", "member-app"],
        "loader": ["docker", "build", "--platform", "linux/amd64", "-f", "deploy/aws/loader.Dockerfile",
                   "-t", f"{repos['loader']}:{IMAGE_TAG}", "."],
    }
    for build in builds.values():
        run(*build)
    # HAPI: the exact image that runs locally.
    if not succeeds("docker", "image", "inspect", "hapiproject/hapi:latest"):
        run("docker", "pull", "hapiproject/hapi:latest")
    run("docker", "tag", "hapiproject/hapi:latest", f"{repos['hapi']}:{IMAGE_TAG}")

    # Docker signs in to ECR with a 12-hour token. On Windows, Docker Desktop keeps
    # logins in Credential Manager (through docker-credential-desktop/-wincred), which
    # rejects a token this long ("The stub received bad data"). Docker picks those
    # helpers up from the folder docker.exe lives in, even with no store configured.
    # So login and push run docker.exe by its full path, with that folder taken off
    # PATH and their own settings folder: Docker then keeps the token in that folder,
    # which is deleted straight after. Your normal Docker settings are not touched.
    docker_exe = shutil.which("docker")
    docker_dir = os.path.normcase(os.path.dirname(docker_exe))
    docker_config = os.path.join(HERE, ".terraform", "docker-config")
    os.makedirs(docker_config, exist_ok=True)
    with open(os.path.join(docker_config, "config.json"), "w", encoding="utf-8") as f:
        f.write("{}")
    path_without_helpers = os.pathsep.join(
        p for p in os.environ.get("PATH", "").split(os.pathsep) if p and os.path.normcase(p.rstrip("\\/")) != docker_dir)
    docker_env = {**os.environ, "DOCKER_CONFIG": docker_config, "PATH": path_without_helpers}
    try:
        password = run("aws", "ecr", "get-login-password", "--region", region, capture=True)
        run(docker_exe, "login", "--username", "AWS", "--password-stdin", registry, input=password, env=docker_env)
        for name in ("gateway", "member-app", "loader", "hapi"):
            run(docker_exe, "push", f"{repos[name]}:{IMAGE_TAG}", env=docker_env)
    finally:
        shutil.rmtree(docker_config, ignore_errors=True)

    # 3. Everything else. Terraform shows the plan and asks before creating anything.
    run("terraform", "apply", "-input=false", *AUTO_APPROVE, cwd=HERE)
    _outputs = None
    # New images under the same tag: make running services pick them up.
    for service in outputs()["services"]:
        aws("ecs", "update-service", "--cluster", outputs()["cluster"], "--service", service, "--force-new-deployment")
    status()
    print("\nNext: python deploy/aws/manage.py load-data   (first time only; HAPI takes 2-3 minutes to start)")


def load_data():
    o = outputs()
    net = {"awsvpcConfiguration": {"subnets": o["loader_network"]["subnets"],
                                   "securityGroups": o["loader_network"]["security_groups"],
                                   "assignPublicIp": "ENABLED"}}
    task = aws("ecs", "run-task", "--cluster", o["cluster"], "--launch-type", "FARGATE",
               "--task-definition", o["loader_task_definition"], "--network-configuration", json.dumps(net))
    arn = task["tasks"][0]["taskArn"]
    print("Loader started. It waits for HAPI, then loads 32 bundles: allow about 10 minutes.")
    while True:
        time.sleep(20)
        t = aws("ecs", "describe-tasks", "--cluster", o["cluster"], "--tasks", arn)["tasks"][0]
        print(f"  {t['lastStatus']}", flush=True)
        if t["lastStatus"] == "STOPPED":
            break
    code = t["containers"][0].get("exitCode")
    task_id = arn.rsplit("/", 1)[1]
    run("aws", "logs", "tail", o["log_group"], "--log-stream-names", f"ecs/loader/{task_id}",
        "--region", o["region"], "--since", "1h", check=False)
    if code != 0:
        sys.exit(f"Loader failed (exit code {code}, reason: {t.get('stoppedReason', '')}).")
    print("\nData loaded. The patient ids above are the cloud ids: use one with add-member.")


def add_member(patient_id: str, email: str):
    """Create a Cognito sign-in for a member. Cognito emails them a temporary password."""
    o = outputs()
    aws("cognito-idp", "admin-create-user", "--user-pool-id", o["user_pool_id"], "--username", email,
        "--user-attributes", f"Name=email,Value={email}", "Name=email_verified,Value=true",
        f"Name=custom:fhir_patient,Value={patient_id}", "--desired-delivery-mediums", "EMAIL")
    print(f"Created a sign-in for Patient/{patient_id}. Cognito has emailed a temporary password to {email};")
    print("you choose your own password the first time you sign in.")


def status():
    o = outputs()
    services = aws("ecs", "describe-services", "--cluster", o["cluster"], "--services", *o["services"])["services"]
    for s in services:
        print(f"  {s['serviceName']:12} running {s['runningCount']} of {s['desiredCount']}")
    db = aws("rds", "describe-db-instances", "--db-instance-identifier", o["db_instance"])["DBInstances"][0]
    print(f"  {'database':12} {db['DBInstanceStatus']}")
    print(f"\nMember app:   {o['member_app_url']}")
    print(f"FHIR base:    {o['fhir_base_url']}")
    print(f"Backend clients registered: {', '.join(o['registered_backend_clients']) or 'none'}")


def stop():
    o = outputs()
    for service in o["services"]:
        aws("ecs", "update-service", "--cluster", o["cluster"], "--service", service, "--desired-count", "0")
    aws("rds", "stop-db-instance", "--db-instance-identifier", o["db_instance"], check=False)
    print("Stopping. While stopped you pay only for storage (a few dollars a month).")
    print("Note: AWS starts a stopped database again by itself after 7 days. For a longer break, use 'down'.")


def start():
    o = outputs()
    aws("rds", "start-db-instance", "--db-instance-identifier", o["db_instance"], check=False)
    print("Waiting for the database (a few minutes)...")
    run("aws", "rds", "wait", "db-instance-available", "--db-instance-identifier", o["db_instance"],
        "--region", o["region"])
    for service in o["services"]:
        aws("ecs", "update-service", "--cluster", o["cluster"], "--service", service, "--desired-count", "1")
    print("Started. HAPI needs 2-3 minutes before sign-in works.")
    status()


def down():
    run("terraform", "destroy", cwd=HERE)


if __name__ == "__main__":
    argv = [a for a in sys.argv if a != "--yes"]
    cmd, args = (argv[1] if len(argv) > 1 else ""), argv[2:]
    commands = {"check": check, "plan": plan, "up": up, "load-data": load_data, "status": status,
                "stop": stop, "start": start, "down": down}
    if cmd == "_creds":
        print_cli_credentials()
    elif cmd in commands and not args:
        commands[cmd]()
    elif cmd == "add-member" and len(args) == 2:
        add_member(*args)
    else:
        sys.exit(__doc__)
