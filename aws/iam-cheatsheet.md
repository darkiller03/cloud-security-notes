# IAM cheat sheet (attacker's view)

IAM (Identity and Access Management) decides **who** can do **what** on **which** AWS resource.
It is global: it does not belong to any region.

## Identities

| Concept | What it is | Example | Why attackers care |
| --- | --- | --- | --- |
| **Root user** | The account owner. Can do everything, including closing the account | My Builder ID (Google + MFA) | Full takeover. Must have MFA, never used day to day |
| **IAM user** | A person or program with **long-term** credentials (password and/or access keys) | `karim-admin` | Leaked access keys = direct entry into the account |
| **IAM group** | A set of users that share the same policies. Not an identity you can sign in as | `developers` group | Adding yourself to a powerful group = privilege escalation |
| **IAM role** | An identity with **no password and no long-term keys**. Assumed temporarily by a service or a person | Role used by an EC2 instance or a Lambda | Stealing a role's temporary credentials (e.g. from EC2 metadata) |
| **Policy** | A JSON document that allows or denies actions | `AdministratorAccess` | One dangerous permission can be enough to become admin |

## Policy anatomy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::my-bucket/*",
      "Condition": { "IpAddress": { "aws:SourceIp": "203.0.113.0/24" } }
    }
  ]
}
```

- **Effect**: `Allow` or `Deny`
- **Action**: what can be done (`service:Action`, wildcards allowed: `s3:*`, `*`)
- **Resource**: on which resource (ARN)
- **Condition**: optional, when the rule applies (IP, MFA, region, tags...)

Red flags when reading a policy: `"Action": "*"`, `"Resource": "*"`, `iam:*`, `iam:PassRole`, `sts:AssumeRole` on `*`.

## Policy types

- **Identity-based**: attached to a user, group or role
- **Resource-based**: attached to a resource (e.g. S3 bucket policy). Can grant access to other accounts or to everyone (`"Principal": "*"`)
- **SCP (Service Control Policy)**: set by an AWS Organization. Sets the **maximum** permissions of a whole account. Grants nothing by itself
- **Permissions boundary**: sets the maximum permissions of one user or role

## How AWS decides (evaluation logic)

1. Everything is **denied by default**
2. An **explicit Deny anywhere always wins** (SCP, boundary, identity or resource policy)
3. Otherwise, the request needs an **Allow**, and it must fit inside every limit (SCP, boundary)

> SCP explicit deny > IAM `AdministratorAccess`

## Credential types and ID prefixes

| Prefix | Meaning |
| --- | --- |
| `AKIA` | Long-term access key (IAM user) |
| `ASIA` | Temporary access key (from STS, e.g. an assumed role). Comes with a session token |
| `AIDA` | IAM user ID |
| `AROA` | IAM role ID |
| `AGPA` | IAM group ID |
| `ANPA` | Managed policy ID |

Where credentials leak in real life: public GitHub repos, `.env` files, Docker images, CI/CD logs, EC2 instance metadata (IMDSv1), backups in public S3 buckets.

## First commands an attacker runs with stolen keys

```
aws sts get-caller-identity          # who am I? (cannot be blocked by IAM)
aws iam list-attached-user-policies --user-name <name>
aws iam list-user-policies --user-name <name>
aws iam get-account-authorization-details   # everything, if allowed
```

## Lessons from my own account

- My Free plan account is inside an AWS-managed Organization. An SCP restricts it to **eu-north-1** only
- `aws s3 ls` was denied in eu-west-3 with "explicit deny in a service control policy", even with `AdministratorAccess`
- IAM commands worked from the start because IAM is global

## Self-test (answer without notes)

1. What is the difference between a user and a role?
2. Why does a role never have long-term keys?
3. An `AKIA` key and an `ASIA` key: which one expires?
4. A user has `AdministratorAccess` but gets AccessDenied. Give two possible reasons.
5. Why is `get-caller-identity` the first command attackers run?
