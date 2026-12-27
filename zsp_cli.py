import argparse
import json
import os
import re
import secrets
import sys
from datetime import datetime, timedelta, timezone
import boto3
from botocore.exceptions import ClientError, NoCredentialsError

AUDIT_LOG_FILE = "zsp_audit.log"

def validate_ticket(ticket_id: str) -> bool:
   return bool(re.match(r"^(INC|CHG|JIRA|SEC)-\d{3,6}$", ticket_id.upper()))

def write_audit_log(event: dict) -> None:
   with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as log_file:
       log_file.write(json.dumps(event) + "\n")

def assume_role_live(role_arn: str, session_name: str, duration: int) -> dict:
   sts_client = boto3.client("sts")
   response = sts_client.assume_role(
       RoleArn=role_arn,
       RoleSessionName=session_name,
       DurationSeconds=duration,
   )
   creds = response["Credentials"]
   return {
       "AccessKeyId": creds["AccessKeyId"],
       "SecretAccessKey": creds["SecretAccessKey"],
       "SessionToken": creds["SessionToken"],
       "Expiration": creds["Expiration"].isoformat(),
   }

def assume_role_simulated(role_arn: str, duration: int) -> dict:
   expiration = datetime.now(timezone.utc) + timedelta(seconds=duration)
   return {
       "AccessKeyId": "ASIA" + secrets.token_hex(8).upper(),
       "SecretAccessKey": secrets.token_urlsafe(30),
       "SessionToken": "IQoJb3JpZ2luX2VjE" + secrets.token_urlsafe(48),
       "Expiration": expiration.isoformat(),
   }

def main() -> None:
   parser = argparse.ArgumentParser(
       description="Zero Standing Privilege (ZSP) AWS STS Temporary Access CLI"
   )
   parser.add_argument("--role-arn", required=True, help="Target AWS IAM Role ARN")
   parser.add_argument("--ticket", required=True, help="Approved ticket ID (e.g., SEC-1042)")
   parser.add_argument("--reason", required=True, help="Business justification for elevated access")
   parser.add_argument(
       "--duration",
       type=int,
       default=900,
       help="Session duration in seconds (900-3600, default: 900 / 15 mins)",
   )
   parser.add_argument(
       "--simulate",
       action="store_true",
       help="Run in sandbox simulation mode without live AWS credentials",
   )

   args = parser.parse_args()
   requester = os.getenv("USER", "unknown-engineer")
   timestamp = datetime.now(timezone.utc).isoformat()

   if not (900 <= args.duration <= 3600):
       print("[DENIED] Duration must be between 900 (15m) and 3600 (60m) seconds.")
       sys.exit(1)

   if not validate_ticket(args.ticket):
       audit_entry = {
           "timestamp": timestamp,
           "requester": requester,
           "role_arn": args.role_arn,
           "ticket": args.ticket,
           "reason": args.reason,
           "status": "DENIED_INVALID_TICKET",
       }
       write_audit_log(audit_entry)
       print(f"[DENIED] Invalid ticket format '{args.ticket}'. Expected format: SEC-1042 or INC-2048.")
       sys.exit(1)

   session_name = f"zsp-{requester}-{args.ticket.upper()}"

   try:
       if args.simulate:
           creds = assume_role_simulated(args.role_arn, args.duration)
           mode = "SIMULATION"
       else:
           creds = assume_role_live(args.role_arn, session_name, args.duration)
           mode = "LIVE_AWS_STS"

       audit_entry = {
           "timestamp": timestamp,
           "mode": mode,
           "requester": requester,
           "role_arn": args.role_arn,
           "session_name": session_name,
           "ticket": args.ticket.upper(),
           "reason": args.reason,
           "duration_seconds": args.duration,
           "expiration": creds["Expiration"],
           "access_key_id": creds["AccessKeyId"],
           "status": "GRANTED",
       }
       write_audit_log(audit_entry)

       print("\n============================================================")
       print("  ZERO STANDING PRIVILEGE (ZSP) - TEMPORARY ACCESS GRANTED")
       print("============================================================")
       print(f"Mode          : {mode}")
       print(f"Requester     : {requester}")
       print(f"Target Role   : {args.role_arn}")
       print(f"Ticket ID     : {args.ticket.upper()}")
       print(f"Justification : {args.reason}")
       print(f"Expires At    : {creds['Expiration']} ({args.duration // 60} mins)")
       print("------------------------------------------------------------")
       print(f"export AWS_ACCESS_KEY_ID=\"{creds['AccessKeyId']}\"")
       print(f"export AWS_SECRET_ACCESS_KEY=\"{creds['SecretAccessKey'][:12]}...[REDACTED]\"")
       print(f"export AWS_SESSION_TOKEN=\"{creds['SessionToken'][:24]}...[REDACTED]\"")
       print("============================================================")
       print(f"[AUDIT] Event logged to {AUDIT_LOG_FILE}\n")

   except (ClientError, NoCredentialsError) as err:
       audit_entry = {
           "timestamp": timestamp,
           "requester": requester,
           "role_arn": args.role_arn,
           "ticket": args.ticket.upper(),
           "status": "ERROR",
           "error": str(err),
       }
       write_audit_log(audit_entry)
       print(f"[ERROR] STS AssumeRole failed: {err}")
       sys.exit(1)

if __name__ == "__main__":
   main()
