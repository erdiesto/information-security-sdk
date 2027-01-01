# Repository protection

The project uses `erdiesto` as its sole maintainer. Contributors can fork the repository and submit pull requests. Only users with repository write permissions can create branches in the main repository or merge pull requests.

Protect `main` with required pull requests, the `security-ci` status check, and restrictions on force pushes and deletion. Apply protections to administrators where supported. A single owner cannot approve their own pull request, so the required approval count may be zero. The owner reviews and merges manually. If additional maintainers are introduced, enable appropriate human and CODEOWNERS review requirements.

Keep workflow token permissions read-only by default. Restrict the release environment to `main` and configure available protection rules. GitHub plan capabilities may vary. Enable private vulnerability reporting.

The release workflow produces workflow artifacts. Publishing a GitHub release is a separate owner action. Signed provenance and SBOM support remain future work.

References [GitHub branch protection](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches), [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use), [SLSA](https://slsa.dev/how-to/get-started).
