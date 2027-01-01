# Game security review

Game security includes application, economy, multiplayer, content delivery and player privacy risks. OWASP web and mobile controls remain relevant. Game-specific checks are tracked separately and do not imply OWASP compliance.

## Run

```bash
infosec-sdk game-catalog
infosec-sdk protect-me ./game --policy ./security-policy.json --format markdown
```

The source scanner flags seven kinds of **review candidates** in conventional Godot GDScript, Unity C#, and Unreal C++ files. It does not execute game code. It may match comments or miss multiline code, generated code, visual scripts and binary assets. Rule IDs GME001–GME007 do not prove an exploitable issue. Existing policy rules determine blocking.

## Review coverage

| Area | Evidence to obtain |
|---|---|
| Server authority | Server owns balances, damage, inventory, unlocks and competitive scores |
| RPC ownership | Sender and object ownership validated, with input bounds and action constraints |
| Rewards | Duplicate events, retries and concurrent completions cannot award twice |
| Trading | Atomic transfers preserve item and currency totals |
| Payments | Receipts validated, refunds and entitlement revocation handled |
| Local saves | Modified local state cannot create server entitlements |
| Godot PCK / ZIP | Trusted source, signed updates and controlled resource overrides |
| Unity AssetBundles / Addressables | Trusted delivery, integrity and restrictions on untrusted content |
| Unreal replication | Server RPC validation, visibility and replication scope |
| Matchmaking | Trusted result submission and ranking updates |
| Movement | Server constraints for movement, hit timing and cooldowns |
| Automation | Bot detection with false-positive review and appeals |
| Mods | Isolated scripts, size limits and explicit permissions |
| Supply chain | Pinned plugins, build credentials and signed artifacts |
| Client resilience | Tamper signals combined with server decisions |
| Availability | Message size, rate and connection budgets with bounded recovery tests |
| Privacy | Chat, telemetry, identifiers and retention limits |
| Accounts | Linking, recovery and session revocation |

The 18 catalog topics include manual checks. A static candidate never marks a control passed. Some topics require server code or an authorized test environment. The SDK does not inspect Unity scenes, Unreal Blueprints or compiled game binaries yet.

## Research and limitations

- [Godot resource pack security guidance](https://docs.godotengine.org/en/latest/tutorials/export/exporting_pcks.html) discusses untrusted packs and signing patches.
- [Unity security guidance](https://unity.com/blog/engine-platform/upm-dependency-confusion-assetbundle-security-in-the-editor) covers package provenance and untrusted bundles.
- [Epic RPC documentation](https://dev.epicgames.com/documentation/unreal-engine/remote-procedure-calls-in-unreal-engine) describes server validation.
- [Medium multiplayer ownership tutorial](https://medium.com/%40ridh57837/a-complete-unity-multiplayer-tutorial-for-building-multiplayer-games-with-ugs-d3d69632063c) discusses server-side ownership checks.
- [Medium Unreal authority and replication](https://ctdidier27.medium.com/authority-and-replication-ue5-8ba178f8160a) illustrates authority boundaries.
- [Medium PlayerPrefs review](https://medium.com/realm/saving-data-in-unity3d-using-playerprefs-3174ab599cd0) recommends limiting local preferences to non-sensitive state.
- [Medium consensus-based cheat detection](https://rockbag.medium.com/consensus-based-cheat-detection-for-multiplayer-games-fc8abfde8f39) describes a prototype. Consensus alone does not establish trustworthy game state.

Articles are educational references. Confirm behavior against the actual engine version, code and deployment.
