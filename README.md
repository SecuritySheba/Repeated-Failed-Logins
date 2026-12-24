# Splunk Detection: Repeated Failed Logins Followed by a Success

A home lab project that detects possible brute-force SSH attacks in Splunk, with a short incident investigation and recommended response.

**Note:** The dataset is synthetic. I generated it for practice, so it contains no real company or user data.

## Goal

Find sources that fail many logins and then succeed, which can mean a password-guessing attack worked.

## Tools

- Splunk Cloud (trial)
- Splunk Search Processing Language (SPL)
- A synthetic SSH authentication log (`auth_practice.log`), about 190 events over three days

## Step 1: Find the noisy sources

I counted failed logins by source IP address.

![Failed logins by IP](01-failed-logins-by-ip.png)

One address, **203.0.113.45**, had far more failures (78) than anyone else. A second address, 192.0.2.77, had 6 failures and never logged in, which looks like background scanning.

## Step 2: Build the detection

This search flags any address with 10 or more failures and at least one success:

```
source="auth_practice.log" ("Failed password" OR "Accepted password")
| rex "(?<result>Failed|Accepted) password for (?:invalid user )?(?<user>\S+) from (?<src_ip>\S+)"
| stats count(eval(result="Failed")) as failures count(eval(result="Accepted")) as successes values(user) as users by src_ip
| where failures>=10 AND successes>=1
```

![Detection result](02-detection-result.png)

Only 203.0.113.45 matched.

## Step 3: Save it as an alert

I saved the search as a scheduled alert that runs hourly over the last 60 minutes and triggers when any result is returned.

![Alert settings](03-alert-settings.png)

Because the sample data is from December 21 to 23, 2026, the alert will not fire on a rolling 60-minute window. I validated the detection logic by running the search over all time.

## Incident Report

**Summary:** On Dec 22, 2026 at about 3:14 AM, the address 203.0.113.45 made 78 failed login attempts in roughly seven minutes. It tried ten account names: admin, backup, deploy, guest, jenkins, oracle, postgres, root, test and ubuntu. At 3:21 AM it logged in successfully as **deploy**, and the session lasted about 41 minutes.

**Assessment:** This pattern matches a successful brute-force or password-guessing attack. The **deploy** account should be treated as compromised.

**Recommended actions:**

1. Disable the deploy account and reset its password.
2. Block 203.0.113.45 at the firewall.
3. Review what the deploy account did during that session.
4. Check other systems for logins from the same address.
5. Turn on multi-factor authentication and key-based SSH, and limit which addresses can reach SSH.

## What I Learned

- How to pull fields out of raw logs with `rex`
- How to combine failure and success counts to catch an attack that worked
- That a detection needs a threshold tuned to what is normal in the environment

## Next Steps

- Add a time window so failures and a success have to occur close together
- Add a dashboard of failed logins over time
