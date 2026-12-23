# Napoleon: Total War — how the land battle AI decides where to put units

**The short answer:** the AI can choose an enemy formation to oppose before it chooses a place to stand. It groups nearby troops, weighs the two armies, creates jobs against enemy groups or along a defensive line, and assigns units to those jobs. Inside a job, several tactics can divide the troops or take control of the same formation in turn. Separately, a local engagement manager considers particular enemies, sides to attack and points to retreat to. A regiment can therefore belong to the attack on one body of troops but receive a much more specific instruction than “advance on its centre.” [A–F, L–O]

**Scope and evidence.** This is a static reading of the stock land-battle executable, not a record of a battle. Rules stated below are verified branches or calculations unless marked as interpretation, example or unknown. “Why” means the inputs that change a decision, not a claim about the designers' intentions. Bracketed letters point to the evidence index at the end. Distances are game-coordinate units in the ground plane; some distance calculations use an approximation. Counters count updates of the indicated system, not seconds. The separate section on current KNTWR defaults is based on project source, not attributed to stock Napoleon.

## 1. What information does it have?

There are **different lists for estimating the balance of forces and for choosing spatial targets**. The broad army comparison collects own and opposing alliance units without testing for hidden status at collection or in the strength sum. The enemy grouping pass, in contrast, matches unit identities against an alliance target list and removes invalid and hidden units. The local engagement generators also consult the alliance list, independently of the grouping pass. We cannot assume every consumer repeats the same filter. [A, B, L]

**Interpretation:** a hidden regiment can stop being part of a visible group to attack without necessarily disappearing from the balance of forces. This establishes neither omniscience nor identical fog of war for player and AI. How the alliance list acquires and remembers contacts, and how informative every field remains while hidden, are not established.

A spatial group is built by proximity to **any member**, not just a group's centre. The land test takes approximate centre distance, subtracts both formations' extents and asks whether the remainder is below 40. The first compatible group can take the unit; nearby groups can subsequently merge. A chain of neighbouring regiments can thus count as one group even when its ends are far apart. When rebuilding, the greatest overlap exceeding half an old group's remaining membership can preserve its ID and position history. A plan can follow that ID while the group's shape changes. [B]

For a land group the AI calculates a mean position, chooses a member heading that minimizes total angular disagreement and encloses the formations' corners in an oriented rectangle. The **mean, rectangle centre, front midpoint and requested destination are not interchangeable**. Two long lines can have distant centres and a small gap between their edges. Many engagement and phase tests use the latter kind of separation. [B]

### How the decisions fit together

```mermaid
flowchart TD
    R[Alliance rosters and contacts] --> B[Broad force assessment]
    B --> P[Attack or defence posture]
    R --> G[Filtered spatial groups]
    G --> J[Group plans]
    P --> J
    J --> A[Assignment by plan and army]
    U[Controlled units] --> A
    A --> T[Tactics and formation goals]
    U --> L[Local engagement choices]
    R --> L
    T --> C[Unit orders and control handoffs]
    L --> C
    G --> H[Separate High Level Planner]
    T -->|Existing tactic state| H
    H --> C
```

This is a **dependency sketch**, not a sequence through which every order must pass. The group planner and local manager receive the same controlled roster. The local manager does not simply inherit a winning group's list. The separately named **High Level Planner** runs later, can read existing tactic identity, and can give special tasks priority. It is not a universal starting point that first selects every attack or defence. [A, L, O, P]

## 2. What makes it attack or defend?

The controller records starting strengths and revisits a twelve-way posture decision. For the ordinary land comparison it combines two unit strength channels, halving a routing unit's contribution before rounding the total. Below, **M** and **R** mean the channels predominantly used in melee and ranged comparisons respectively. Those names are interpretations of their consumers. Neither is a head count, and the complete formula turning unit statistics into each channel is unknown. Composition and losses also have separate inputs. [B, C, M]

The posture decision is a vote with continuity. One default choice starts with one point; the previous non-default choice gets three. For positive own strength `S` and enemy strength `E`, the initial bands work roughly as follows, before additional votes and redirections. [C]

| Balance | What the initial votes favour |
|---|---|
| Enemy below the integer half of own strength | A strong attack option, with a second attack option also gaining votes. A component comparison can add another nine to the first. |
| Enemy weaker, but not in that first band | Two attack options gain with relative advantage. A defensive context can still give substantial weight to defence. |
| Enemy at least as strong, but `3E < 4S` | Attack and defence each get three; context gives one of them three more. |
| Enemy stronger still, but below twice own strength | Defence gains with the relative deficit. |
| Enemy at least twice as strong | Defence gets twelve; a separate posture also gains with the deficit. |

The relative advantage terms use integer tenths of the difference divided by the weaker side's strength. Nonpositive totals have separate handling. The winner of the raw vote is **not necessarily the final mode**. Some choices are redirected toward attack when the defensive context is absent; other composition tests can redirect an apparent attack to defence. An existing mode can also survive a new vote. [C]

The context itself includes alliance and army flags, other controller state and a comparison of artillery-related sums. In one branch an opposing sum **greater than 1.5 times** the friendly sum vetoes that defensive context. This is a comparison of contributions from qualifying units, not necessarily the number of batteries. It does not prove that a side designated defender must stand still, nor that superior enemy artillery always causes an attack. [C]

The AI compares losses with each side's own starting aggregate. One branch tests own losses of at least 31% and worse than the enemy's, or at least 15% and worse than ten times the enemy's percentage. These amplify particular composition-dependent votes under additional conditions. **Neither percentage is a universal retreat trigger.** Even a later check involving half starting strength and a controller counter above 1,200 requires a particular prior choice and other gates. A posture change, a local retreat order and a unit routing are different events. [C, L]

## 3. Which enemy group gets which troops?

On the ordinary battlegroup-attack branch, **every nonempty opposing group** can generate a job. Its initial priority is group strength plus 70. A special mode can first propose the strongest positive-strength group at strength plus 100. Matching plan type and target ID refresh an existing job rather than creating a second attack or overwriting its priority with every new proposal. A lost target or empty membership can remove the plan. [D]

The planner then asks how badly each job needs help. Using the separately rounded land-channel totals for target strength `T` and already committed friendly strength `F`, it adjusts the stored base as follows in attack modes. [D]

| Committed strength | Adjustment |
|---|---:|
| `2F < T` | +60 |
| Otherwise `F < T` | +40 |
| Otherwise `F ≤ 2T` | +20 |
| `F > 2T` | −20 |

For a particular regiment it then adds several considerations:

- **Continuity:** +60 per matching entry in the job's existing membership. Staying is attractive, not compulsory.
- **Composition:** two independent +40 opportunities compare enemy R with committed M for a mounted candidate, and enemy M with committed R for missile cavalry. Each also requires the relevant classes in the eligible roster. This is not a fixed cavalry quota.
- **Proximity:** +60 within 100 of the target rectangle, +40 through 200, +20 farther away. Another term rewards relative closeness, subtracting other roster units closer to the target centre than this unit's measured rectangle distance. This mixes two references rather than simply sorting by centre distance.
- **Overcommitment:** beyond twice the target land strength the whole bid is shifted right two bits, roughly quartering an ordinary positive score. There is a similar routing adjustment, but the normal assignment pass already excludes routing candidates. [D]

**Example:** an existing member just outside 200 gets 60 for membership and 20 for distance. A newcomer inside 100 gets 60 for distance. Before the other terms, the old member still leads by 20. Conversely, a much less adequately covered enemy group can draw the regiment away.

Allocation is greedy but considers substitutes. First identify the unit with the highest individual positive bid across jobs. Among jobs ranking **that unit** first, compare `2 × best − second`. A job without a runner-up uses its best score twice. A job offering 95 with a fallback of 40 can therefore beat one offering 100 with a fallback of 99 for the same unit: 150 versus 101. Commit, refresh and repeat. This is not the local engagement rule in section 9. [D]

The winning plan can have separate children for different friendly armies. A member normally joins the child corresponding to its army, falling back to the first. Within a child, the main attack or line tactic groups available troops spatially again. An empty main body normally starts with the strongest cluster; a particular attack flag instead favours the cluster nearest the target centre. Nearby qualifying clusters can join it. **Interpretation:** assembling a coherent body and allocating overall strength are distinct problems. [E, F]

## 4. Which tactics can take control?

Existing tactics first get continuation and reservation checks. The selector then considers allowed, inactive, untried tactics, takes the strictly highest positive bid, lets it claim resources, checks activation and repeats. Equal bids retain the earlier candidate in construction order. Active tactics can release units; a bid alone does not prove a tactic ran. [E]

| Attack-child candidate, in construction order | Bid if eligible | What it can control |
|---|---:|---|
| Attack Battlegroup | 1 | Main formation against the group |
| Outflank | 100–164 | One detached wing |
| Double Envelopment | 80–144 | Two detached wings |
| Stop and Shoot | 164 | Borrows the main formation controller |
| Limbered Artillery | 164 | Eligible gun teams |
| General Support | 1 | Supporters attached to another formation |

**Outflank, Double Envelopment and Stop and Shoot are pairwise exclusive within the same child.** Prior use and phase can also block reuse. This does not prevent other compatible tactics from running together or another army child from making a different choice. A separate reinforcement fallback gets remaining eligible rows; it is not a seventh equal bidder. Defend Line belongs to a different plan family. [E, H, K]

### How close is close enough?

The selector uses the existing phase **before** updating it for the active tactics. Contact and engagement states can set a phase first. For example, if at least 80% of the child satisfy the contact-or-selected-engagement test, that branch yields phase 7. Smaller shares combined with a separate ranged/status test can also qualify. Some higher phases resist falling back. The exact meaning of every contributing status is unknown. [E]

Otherwise, the main group's footprint gap to the target gives phase 5 at up to 175, phase 4 through 300, phase 3 through 750, and normally 2 farther out. An existing matching phase can persist below **twice the squared threshold**, not twice the distance. For example, on this distance branch phase 5 can survive a gap of 200 even though 200 would not newly enter it. A secondary army can be capped at phase 4 until a target contact condition is observed. The proposed next phase is a separate value that active tactics can veto. [E]

## 5. Where does the main attack form and advance?

Attack and defence request different formation templates. A candidate must fit its flags, unit-count bounds, any compatibility list and minimum composition percentages. The selector distinguishes equipped artillery, mounted troops and a third qualifying group including infantry. It tries to fit actual units into template parts; an underfilled required part can incur a factor of 0.01. Template weight also matters. **There is no single hard-coded perfect line for every roster.** Which data-defined template wins for a particular army was not established. [F]

The attack can wait for relevant guns to limber, change formation, reform locally, move to a staging line, advance on the target or take an oblique detour. These are alternatives with transitions, not mandatory consecutive waypoints. [F]

- **Ready enough:** a suitable controller/formation plus at least 60% formed can suffice. A staging gate can remove even that percentage requirement, for example in certain late phases or when either group has one unit. The attack need not wait for 100%.
- **Reform:** turn toward the enemy from the current front and ask for a nearby anchor. At gaps up to 140 a poorly aligned body can reform if staging, zone and footprint checks allow it. Being ready and within about 60° of the required heading can avoid this. Repeated successful submissions can also move the state on.
- **Move to form up:** when unready, staging enabled, gap **and** a changing staging cap above 160, and the proposed rectangle acceptable, put the new **front 50 ahead of the current front**, in the direction from own centre to enemy mean. It is not 50 short of the enemy. The cap starts at 525 and can fall with the prospective phase and repeated qualifying evaluations; it is not weapon range.
- **Move to target:** start with the enemy mean. If the formation fails to fit, try shorter distances in steps of 10. At half the original distance or less, the search can restore the original enemy point with a different submission flag. It does not prescribe a halfway halt. Enemy movement, an absent command or reaching the vicinity of the old goal can trigger a refresh. [F]

**Example:** own centre `(0,0)`, depth 20, facing north, front `(0,10)`, enemy mean `(0,400)`. With the staging conditions met, the requested front is `(0,60)` and the rectangle tested is centred at `(0,50)`. A short advance here is consistent with forming up, not evidence that the AI has mistaken the enemy's location.

Formation destination and permission to engage also differ. Earlier phases can mark units moving, later ones advancing or attacking. One phase combination switches at a gap of 30, but reforming below 60% and other conditions can override it. There is no general “charge at 30” rule. [F]

## 6. What does “flanking” mean?

There are **three different decisions**: detach one or two wings, divert the main body, or give a single regiment a position beside one enemy. The distances and reasons differ. [G, L]

### Detached wings

Both wing tactics require an existing lead tactic, no relevant veto or previous-use block, and a target whose routing-related composition measure is not 100. A spatial test can admit the lead; otherwise, if it has qualifying shooters, at least one qualifying pair must be within 1.5 times **squared** range. The available pool is what the tactic can draw on now, not the whole army. [G]

| Additional test | One wing | Two wings |
|---|---|---|
| Phase | 4 or 5; extra stored-value gate in 4 | 5 |
| Target land units | At least 3 | At least 5 |
| Available strength | At least 60% of target, pool over 2 units | At least integer `4 × target / 5` |
| Usable sides | Either | Both |
| Initial claim | 1 to half the pool, rounded down, only if that ceiling exceeds 1 | 2 to the smaller of eligible count and half the pool rounded down plus 1 |

A separate suitability total must be positive. A weaker pool with more units gets credit; a weaker pool without that numerical advantage loses credit. A high target missile-cavalry measure and some relative composition tests can help. A slope flag raises the starting value when enough target formations face a pronounced downward gradient across three samples. These are **admission tests**, not proportional increases to the final bid. The final ranges in section 4 use stored pseudo-random words modulo 65, not demonstrated fresh rolls every update. Double envelopment can outbid a single wing. [G]

A pool of three can pass the one-wing score gate but fail its claim. Eligible troops include mounted units, light infantry and skirmishers, subject to exclusions including the designated-general predicate and planner role. A single wing prefers eligible troops already on its chosen side. Two wings try to match sides and leave at least one for the other wing where possible. This is not an exclusively cavalry manoeuvre. [G]

The search starts perpendicular to enemy facing, nominally 200 out in phase 4 and 100 otherwise. It tries perturbed bearings, extends for clearance from the enemy rectangle, adjusts for boundaries and tests whether an area fits. The radius is **not** a promised centre-to-centre distance. With one usable side, take it. With two, the single-wing comparison minimizes:

`approximate distance − 5 × min(15, target height − side height)`

The reference is a temporary group built from the flank tactic's members, not demonstrably the army centre or even a populated group on the first claim. **Example:** a level side at distance 150 costs 150. A side at 180 but ten lower than the target costs 130 and wins. The sign matters: this can favour a **lower** point, not universal hill seeking. [G]

The wing initially moves to the side. It can refresh when the point shifts by more than 40, then turn toward the target when formed close enough, without a current command after initialization, or unable to renew the side. Its state and estimated remaining travel can veto a proposed main-body phase change. **Interpretation:** there is coordination, not a fixed countdown to a cavalry charge. [G]

### Main-body detour

The attack formation has its own one-attempt latch, set before the tests. It checks exclusion zones, fixed-artillery share, ranged capability on at least one side and, for a positive combined R total, whether its own share is at most half. From its **front**, it tries rays 5°, 10° and so on up to 85° either side of the enemy bearing, varying which sign comes first. Trial length is 1.1 times front-to-enemy distance. The first acceptable corridor and endpoint win; the endpoint faces back toward the enemy. This is not an exhaustive ranking of the best flank. The main attack in this state can veto a detached flank. [G]

The third form, an individual left, right or rear engagement, is described in section 9.

## 7. Where does it defend?

The ordinary defensive-line search needs the strongest nonempty land group on **each** side. Face from the friendly mean toward the opposing mean and lay the line across that bearing. Initially store the friendly group's point as an anchor; it can persist through subsequent changes. A conditional adjustment can instead extend a ray from the opposing aggregate through the farthest qualifying friendly unit by another 50. The qualifying predicate includes some fixed guns, not every artillery unit. [H]

Try a **500 × 10** transverse strip at the anchor. If that fails spatial or boundary tests, try **30 × 10** there, then a short strip at each original wide-line endpoint in turn. The first fit can relocate the anchor. If none fits this search can fail. The resulting line supplies a midpoint and facing; **500 is candidate geometry, not an order to occupy exactly 500 of frontage**. [H]

The defenders choose a compatible template, reform and address gun readiness. Entering the settled hold requires a matching formation and **100% formed**. Staying there requires only **at least 50%**, provided the template still matches and the line and members have not been marked changed. A coordinate change over 80, angle change over about 30° or length change over 1 can flag a new line. This distinction explains how an imperfect line can remain acceptable after settling. [H]

**Important limit:** a feature-centred defence is tried before the open line. There is code for using a cached feature, facing sectors toward threats and allocating strength across lines. But in this build the fresh feature scorer initializes a success flag to zero, bypasses the operation that could set it and returns the same negative extreme as the initial best. Equality does not replace that best. No other live source of the cached feature was established. The existence of this family is not evidence that ordinary armies actively search for and occupy the best hill. [H]

## 8. Why halt to shoot, creep closer, move guns or keep a general behind the line?

### Stop and Shoot

In phase 5 the main attack must be available for takeover and at least 70% formed. The available pool must have nonzero R, enemy R strictly below twice its own, at least one ranged member whose range covers the footprint gap, and **no artillery-category member**. Target routing composition and another target predicate can veto it. Not every shooter has to be in range. A winning tactic borrows the attack controller; the ordinary main advance stands aside until release. Continued eligibility has its own checks, including shooter status, phase and changed strength comparisons. [I]

Where to draw the firing line depends on the opponent:

1. The AI projects eligible enemy front corners forward along each unit's facing by its range, retaining weights. Without projections it uses the shorter-range calculation below.
2. If own mean range exceeds the enemy mean, it can place a transverse line the **largest qualifying own range** from the enemy mean toward the friendly mean. One long-reaching member can set the initial standoff.
3. Otherwise it considers projected endpoints nearest the friendly footprint first. It accumulates opposing weight and counts each newly covered friendly shooter once. A point adding coverage can win by putting friendly weight ahead or narrowing the remaining nonnegative deficit. This compares potential coverage, not demonstrated line-of-sight optimization. Degenerate results have a fallback using friendly geometry. [I]

The formation approaches within 20 of the selected midpoint, forms on the line and waits for the principal members' commands to clear. During Hold the AI samples **integer mean kills per member**. Only a higher mean advances the latest sample; an improvement more than 100 counter units past the baseline can also reset the baseline. Hold can end when the last improvement is **more than 200** counter units old or when distinct samples show an increase below **0.01 mean kills per counter unit**. Equal sample times do not by themselves fail the rate test. [I]

**Example:** with an unchanged mean since counter 1,000, age alone does not fail at 1,200 but does at 1,201. Individual kills can be invisible after integer division; repeated improvements can extend the hold. This is not a fixed firing timer.

Creep Forward now uses the **minimum** usable qualifying own range. If centre distance exceeds it, advance the proposed midpoint by `approximate distance − minimum range + 3`; otherwise keep the friendly centre. At distance 256 and minimum range 150 that is 109 forward. **Interpretation:** a line initially set by a long weapon can move to bring shorter weapons into play after disappointing results. It need not move if already close enough. [I]

### Artillery

The gun tactic has separate eligibility, activity and elapsed-counter gates. Foot guns far from the strongest friendly group can qualify earlier than the common foot/horse branch; nearby objects and other status checks can block the change. Fixed guns do not qualify through this timed branch. Once relocation is selected, the destination depends on role. [J]

- **Foot battery outside the strongest friendly group:** aim 75 toward that group's mean.
- **Foot battery already in it:** aim toward the strongest opposing group, advancing the greater of 50 and the approximate gap to its rectangle minus gun range. The minimum of 50 applies here, not to every battery order.
- **Horse artillery branch:** probe lateral positions around an opposing reference, account for excluded areas and bounds, choose the nearer side and initially take 30% of the vector toward it. Nearby oriented records and other gun footprints can alter that point.

These are different from deciding **what to shoot at**. The local missile scorer can favour an enemy surrounded by other units on its side. No general search for a hill or unobstructed battery position follows from either rule. [J, M]

### General and reinforcements

General Support compares other active formations exposing controllers. Pairwise preferences include being unmarked, having more members and being closer to the supporter; two votes win. Within the selected body it regroups troops and takes the strongest subgroup. The support destination in the state named Pursuit is its **rear midpoint**, facing the same way, not a fixed distance behind the entire army. [K]

Rally can take priority over Inspire when at least a third of that subgroup is in two particular states and the ability is available. It can send supporters just behind individual recipients. Inspire has separate eligibility and compares proximity and two unit metrics. Their full meanings are unknown. The traced first transition toward Move to Safety is constant false; the name does not prove an always-active self-preservation rule. [K]

Incoming units have a separate Reinforcing Army plan that can be proposed before the posture split. Independently, an ordinary child has a Reinforcement fallback for remaining eligible non-gun, non-special rows, using the lead tactic's point. Neither establishes a permanent reserve percentage. [K]

## 9. What makes an individual regiment fight, flank or pull back?

The local manager generates land offers for **melee, missile attack, an individual flank or retreat**. Ordinary melee, missile and flank offers require a valid, non-routing actor not in withdrawal policy; retreat has its own gates. A routing enemy can still be a melee or missile target. Some close contacts and retreats can lock an offer before ordinary scoring; a strictly higher override level can replace a lock. The other two constant-score generators in this manager are naval boarding and naval T-attack, **not land artillery**. [L]

### Which offers exist?

- **Melee:** ordinary reference-distance gates start at 180, rise to 360 for a mounted family and double again for lancers. Further feasibility and status checks apply. A qualifying existing or strong contact can lock melee only within a strict 50 on the traced path. These are offer gates, not automatic charge ranges.
- **Missile:** requires usable weapons and a non-limbered actor. A footprint test uses 1.1 times current weapon range. Bounds, covered sectors, policy and other conditions can reject it. This does not tell the shooter to stand at 110% range.
- **Individual flank:** project from the target centre left or right by half its width plus 40, or behind by half its depth plus 40. If outside the battle rectangle, retry with 20 extra instead. Check side availability, sector occupancy, bounds and matching region keys. The actor must be out of contact, not artillery, within squared centre distance 64,800, and the target must not be routing. Further role and feasibility gates apply. A tight or loose feature defender must be cavalry or dragoons on this branch. Nearer than 10 to the selected point, a point order can give way to a target order.
- **Retreat:** an active young retreat can retain its point. A fresh one tests contact or a separate nearby-reference list, unit state and other metrics. The point is **40 from the actor directly away from the reference**, only if in bounds. A qualifying forced retreat has level 2 and can displace level-1 forced melee; another branch merely competes. This is not routing or a decoded morale threshold. [L, O]

### What makes one offer worth more?

For a target, start with `V = 0.7M + 0.3R`, quartering the M contribution first if routing. Melee priority is `V`; each flank starts at `0.25V`. Missile priority scales `V` by a target quantity divided by 100, doubles it for the mounted family and quarters it for a target in contact. Ordinary retreat scores `0.05 × own V²`. The exact name of the missile scaling quantity is unknown. [M]

Melee, missile and flank bids start from **priority squared** times a curved matchup factor. The matchup uses the relevant strengths, counts, relative bearing, sampled terrain values and, for shooting, weapon/range information. Better matchups help with diminishing returns. Halving priority quarters the base; the flank's quarter priority gives one sixteenth of the equal-value squared base before other terms. These are not probabilities. [M]

Distance and turning matter. Melee and flank use approximately `1 / (1 + distance/15 + turn penalty)`. Beyond five units the penalty rises in steps from zero within 10° to five beyond 90°; advancing doubles it. Flanking measures the turn toward the proposed point, not just the enemy. Missile uses a different, extent-adjusted distance and angular scale. Some policy gates can zero an otherwise promising bid. [M]

Examples of **conditional** modifiers, not guarantees:

- Lancers get double melee weight against light infantry and a rear-position bonus of 1.5. Some cavalry branches heavily discount frontal engagements. Against routers the separate multiplier is ×2 for lancers, ×4 for light cavalry and ×0.25 for other classes, on top of the changed target value.
- Line infantry get double missile weight against elite, line or militia infantry. Skirmishers can get ×4 against those classes. A matching current missile order can double the bid. Artillery can weight nearby enemy concentration by counting other units around the target, bounded to 1–10 on that branch.
- Keeping **the same flank direction and target** can double a local flank bid. A committed flank zeroes that side's priority; the other side is a different offer.
- Melee and flank must clear a score normalized by the actor's squared M in certain roles: 0.3 for tight defence, 0.0005 for loose defence, 0.005 for advancing. **Interpretation:** a local opening that attracts a loose defender may not draw a tight defender out. [M, N]

### Who gets first choice?

After locks, each open unit finds its two best eligible bids, with a missing second worth zero. Commit the unit with the largest **best minus second** gap, then reconsider the rest. **Example:** A has 90 and 85; B has 65 and 10. B chooses first because losing its best option costs 55 rather than 5. A may no longer want its original first choice. This differs from the group planner's two-stage comparison. Neither solves a global optimization problem. [N]

Commitments change the next bids. Melee tracks pressure and occupied angular sectors. A fully covered nonempty sector mask can veto a bid, partial overlap halves it, and overshooting a remaining positive budget after earlier commitments can multiply the score by 0.3. Exhausted capacity can reject it outright. Missile scoring does not apply that same pressure rule. Multiple attackers can still focus one enemy. [N]

Validation can reject an inadequately supported melee commitment, remove its offers and reopen affected non-forced rows without regenerating the whole candidate list. A unit can finish unassigned. Winners notify their formation controller and enter local control; previously managed units without a winner can return to detachment control. [N, O]

## 10. What can override a plan, and when will orders change?

The later **High Level Planner** has its own admission threshold, initialized to 0.6. Multiple objectives can pass. Shared units are removed from lower-scoring tasks; equal scores favour taking the unit away from the larger task, with a further tie rule. Dependencies can delay dispatch. An admitted objective is still not proof of an issued order. [P]

| Objective | What the traced evaluation actually looks for |
|---|---|
| Protect Flanks | In its general branch, a non-leading enemy group closer to friendly forces than to its own support, with squared separation from that support above 10,000. Other special branches exist. A candidate scores 0.7 or 1. |
| Break Enemy Line | An enemy footprint dimension larger than the friendly maximum and over 70% of world X-span, with over 60% of members passing two capability tests, plus context gates. Not a generic hunt for the weakest centre. |
| Stand Ground | Alliance/context permission plus individually marked eligible units. Separate from the defensive-line plan. |
| Danger Zones | Eligible units can earn admission; some already assigned to Outflank or Double Envelopment are specifically excluded. |
| Faction Tactic | Requires eligible units and a matching registered callback, among other tests. An active task can inhibit Break Enemy Line and several specialist priorities. This does not identify a national personality. |
| Assassinate General | Despite a target filter and a diagnostic name, the traced scorer writes zero. It cannot clear this admission threshold. |

There is **no single decision clock**. [A, B, E, O, P]

| Work | When the traced controller does it |
|---|---|
| Posture | Controller counter modulo 10 equals 1, or a forced refresh. |
| Group geometry/composition | When invalid or `(world counter + group ID) mod 10 = 0`. |
| Plan thinking | Reconcile all primary memberships; ordinarily rotate through at most one primary and one secondary entry using a shared counter. A veto can skip the selected entry. A special pass can visit all primary plans. |
| Local offers | Increment the manager's own counter first; regenerate on multiples of 30 with rows present. Maintain local records between passes. |
| High Level Planner | Subject to mode and world-state gates, a conditional first refresh at controller count 1, then after 10 when the remainder modulo `alliance ID + 21` is 1. Active tasks can update between refreshes. |

Reconsideration is not reissue. A formation request can be suppressed when an existing command differs by less than about 10° and 15 units. Local callbacks compare type, target, side, point and other fields; retreat points within 10 can count as equivalent. A missing command or changed circumstances can justify a new one. **Interpretation:** persistent group IDs, membership bonuses, phase exit bands, locked contacts, same-target preferences and command comparisons all contribute to continuity. There is no complete rewrite of every regiment's orders every 30 ticks. [B, D–F, M, O]

## 11. What current KNTWR changes

These are **project-source findings**, not stock tactical rules. Current launcher defaults enable cavalry orbit, controller histogram/geometry reuse, claim-once and target culling. [Q]

- **Cavalry orbit changes the immediate destination after target selection.** The adapter walks sides, armies and units without an AI-only admission check. An eligible mounted unit with an accepted attack order can acquire a formed-square target and receive circling/clearance points. Direction is deterministic from identity. The adapter **latches acquisition for that order and target even if the target changes stance**. A different order or target clears it; unavailable or invalid geometry and fit constraints can return control to native behaviour. It can therefore affect player-issued orders too. It is not evidence that the stock AI independently decided to orbit.
- **Claim-once is an explicit AI-only gameplay deviation.** Native reinforcement claims can recompute placement after each unit. KNTWR keeps the membership steps and heading history but batches that placement recomputation to the last eligible claim of the pass. It does not postpone unit claims to another tick.
- **Do not infer new strategic weights from reuse or culling.** The source retains the group score and local comparison logic in these paths. This is not proof of identical live results. The separate army-loss morale change does not itself change the starting strength and scores used for AI/rally. Movement timing and morale outcomes can differ without representing a new choice of tactical objective. [Q]

## Limits of the reconstruction

The rules explain conditional preferences, not their frequency in live battles. No runtime observations were made. Unknowns include full spotting and memory, upstream unit-stat weights, several capability and status flags, every posture's reachability, alternate or scripted modes, full task dependencies, difficulty and personality effects, actual mod-pack data and the templates selected by particular rosters. A desired point is not proof that a unit reached it, fired or remained there. This report does not reconstruct campaign strategy, naval tactics, route finding or individual soldiers' final slots.

## Evidence index

Native references are hexadecimal preferred-base virtual addresses in `F:/NTW2/Napoleon Total War/Napoleon.exe`, SHA-256 `44880ec1770f600163a336eec83b4366901484c5cceec83dc326e2932f02a054`. Evidence is static disassembly, decompilation, cross-references, virtual dispatch and data constants. Diagnostic names identify objects; the score, claim, dispatch and order paths establish what those objects can do. Source paths are relative to `F:/NTW2/translated_code/ntw2`.

| Key | Native entry points and evidence |
|---|---|
| A | `709FB0` constructs separate managers; `7B25A0` call order; `7D6510`, especially `7D6EA2` and `7D6EC1`, feeds `7DC090` and `7CD440`. Broad roster `756C80`, `755E50`, `7CE410`; visibility `7D680A–7D68F1`, `7D6DE3–7D6E6D`, `55B0A0`, `768E65`. See also `tools/generate_clone_specs.py:1138-1142,1163,2983-2997`. |
| B | Grouping `7D6030`, `75BE30`, `75BCA0`, `75EEC0`, `7D8740`; geometry `7D9130`, `7D75C0`, `7D8780`, `76E7C0`, `76E7B0`. Strength `7CCD60`, `79C1E0`, `79C940` (land M/R at unit `+BE8/+BEC`); composition `74B570`; class, routing and policy names `767AE0`, `768DE0`. |
| C | `7D7020` and `7D70E8` posture-to-mode map; `7B1FB0–7B2325` votes, context and losses; `796B80` artillery comparison; `7536C0`, `76A230`, `7AE790` redirections. Posture 4 maps to mode 3; 6/8 to mode 2; 7 usually to 2. |
| D | `7C8BD0`, `7C8D80`, `78D980`, `761050`, `70A400`, `7A9020`, `796C80`, `7B5F20` job creation/retention. `7B5D80`, `7B1270`, `749D90` bids; `7492F0`, `749090`, `7CDFC0`, `7C7580`, `7CF3F0` allocation. Compare `src/ai/kntwr_ai_ctrl_geometry.cpp:219-347`. |
| E | `7D99F0`, `7CD010`, `7CCF80`, `7C5140`, plan table `13429D8` → `7D7BF0`, `75F0C0`, `70A980`, `70AE30`, `7DAEF0`. Arbitration `751800`, `7CD4B0`, `75DD00`, `75DD90`, pairs `1453450–145346C`. Phase `76C040`, `76C300`, `76D250`, `76C090`, `7DB1F0`, `76C950`, `7A7380`. |
| F | Claims `752230`, `752280`, `7515A0`; templates `6C66A0`, `6EFD50`, `6EFCF0`, `6EFD70`, `6A2360`, `69F3A0`. Attack `7B1700`, `7D3760`, `7D91D0`, `797100`, `76C7D0`, `7B5910`, `7B5640`, `7A5730`, `7A5910`, `7C7DC0`, `76BDA0`, `7C8820`, `83FD00`. |
| G | Wing bids `7B1980`, `7B1720`, `797690`, `74B700`, `7CD510`, `70AED0`; claims `7523F0`, `7522A0`, `7D34A0`, `7D33B0`, `7547D0`; probes `78E3E0`, `7AA0D0`, `7AE2C0`, `64C5F0`; updates `7D3D70`, `798C50`, `7AA0F0`, `798AE0`, `7AE230`. Main detour `7A5C80`, `7A6510`, `7A61F0`, `7DC3D0`, `749E50`. |
| G (composition) | `7B1AA9` and `7B181D` compare target `+88` with available pool `+7C`; `7B183A` compares pool `+78` with integer `3 × target[+84] / 2`. `74B570` builds the pool totals and target measures differently. These are not percentage-to-percentage comparisons. |
| H | `7C8E20`, `7695B0–76A21B`, `7C7C20`, `761110`, `70A4E0`, `75F460`, `70BC90`, `7D3A90`, `7A53B0`, `797150`, `7B5C00`, `73D3B0`. Feature `769450`, `84DF58`, `84DF90–84DFB2`, `84E026–84E028`, `1325DD8` (−FLT_MAX), `769534–76953E`; conditional sectors `74BA30`, `758BD0`, `76D360`, `7C5AD0`. |
| I | `7B1BD0`, `75BC40`, `76CF30`, `754D80`, `75EE60`, `75ECA0`, `7C3B20` takeover; `85BFB0`, `85B530`, `85B420`, `748D50`, `7CE370`, `791440` line; `762E20`, `766E30`, `7D9190`, `79A720`, `796DF0`, `762B70`, `85BDC0`, `85BCE0` results and creep. |
| J | `55AB90`, `55C230`, `7B1940`, `7D3400`, `752350`, `7C8930`, `7974D0`, `7D3BE0`, `7A6D30`, `7CC6B0`, `7CCAC3–7CCC93`, `7A9360`. |
| K | `85E690`, `85E220`, `85DC30`, `85EC80`, `85EF10`, `85E6F0`, `85C690`, `85EBE0`, `85E7A0`, `85EB50`, `85E4D0` support. `7D68FC`, `7C8CB0`, `75F630`, `7D3E50` incoming army; `70AB70`, `7524A0`, `7D3DB0` fallback. |
| L | `70B310`, `7DB360`, `7980A0`, `75BC50`, `7492A0`; melee `749E90`, `791FD0`, `7D05F0`, `7980E0`; missile `74A090`, `792440`, `798230`; flank `74A8B0`, `7DC300`, `792620`, `798800`; retreat `74AE10`, `7C5C40`, `76CF40`. Naval identification `74A260`, `74A4A0`, `7635F0`, `763890`, `749CE8`. |
| M | `7D3240`, `755BF0`, `755C50`, `755D10`, `755D80` priorities; `6AFC00`, `6B06F0`, `6B0A00` matchup; `79C0D0`, `79C7E0`, `79C730` distance/thresholds; `7D0D10`, `7D23E0`, `7D2FB0`, `7D1510`, `7D2CF0`, `7D1D80`, `7D23D0` scoring. |
| N | `7496E0`, `7C7600`, `748F90`, `74CB50`, `7CF5A0`, `744260`, `7CF800`, `7CF7C0` selection and pressure; `7DB444–7DB452`, `76D9E0`, `79BF40`, `76D940` validation. Compare `src/army/native_unit_update_phases.h:608-661`. |
| O | `7DB360`, `7D53C0`, `752190`, `57E990`, `57E920`, `845D20`, `845C70` cadence/control; `73D5C0`, `73D510`, `798F30`, `799030`, `7993B0`, `7999D0` order comparisons and dispatch. |
| P | `822FE0`, `825040`, `7D90A0`, `854D20`, `854ED0`, `832CB0`, `83C750`, `82B450`, `831490` registration, admission and conflicts. Objective examples `83BDB0`, `82A5A0`, `829CB0`, `82A6E0`, `84A200`, `829E80`, `849DE0`, `82A3B0`, `83CF60`, `82ABB0`, `829780`. |
| Q | Defaults `launcher/main.c:6124,6289`; orbit `src/army/native_cavalry_orbit.h:4-16,43-54,100-110`, adapter `src/army/native_cavalry_runtime.cpp:815-965` especially `876-887,960-963`; claim-once `src/ai/kntwr_claim_once.h:5-27` and native `7524A0`, `74F430`, `826E80`, `82F3A0`; scoring/culling `src/ai/kntwr_ai_ctrl_geometry.cpp:219-347`, `src/army/native_unit_update_phases.h:189-443,519-682,708-742`; gameplay and replay limits `README.md:27-48`. |
