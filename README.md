# Zero Standing Privilege (ZSP) AWS STS Access CLI

## Overview
A Python command-line utility built with Boto3 and AWS Security Token Service (STS) that eliminates permanent, static AWS IAM access keys in favor of short-lived, ticket-justified, time-bounded credentials.

## Key Security Controls Implemented
- Zero Standing Privilege (sts:AssumeRole): Issues ephemeral AWS credentials (AccessKeyId, SecretAccessKey, SessionToken) scoped to 15-60 minute sessions.
- Ticket & Justification Enforcement: Validates incident/change ticket formatting (SEC-XXXX, INC-XXXX, CHG-XXXX, JIRA-XXXX) and requires a business reason before granting elevated role access.
- Structured JSON Audit Logging: Records every access attempt (granted and denied) with requester identity, target IAM Role ARN, session name, ticket ID, and expiration timestamp.
- Sandbox Simulation Mode (--simulate): Supports offline testing and validation without exposing live AWS credentials.

## Example Usage
python3 zsp_cli.py --role-arn arn:aws:iam::123456789012:role/ProdSecurityAuditRole --ticket SEC-1042 --reason "Investigating GuardDuty S3 alert" --duration 1800

## Tools Used
- Python 3
- AWS IAM & AWS STS (AssumeRole)
- Boto3 SDK
