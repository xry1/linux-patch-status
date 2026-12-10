import copy
import json
import mailbox
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import build_pages
import patch_status_dashboard as dashboard
from backlog_agent import topics
from patch_analysis import analyze, commit_references
from applied_evidence import apply_verifications


def message(mid, subject, body, day=1, author=False, parent=None):
    return {'message_id': mid, 'subject': subject, 'body': body,
            'sender': dashboard.DEFAULT_EMAIL if author else 'Reviewer <reviewer@example.org>',
            'date_iso': f'2026-09-{day:02d}T10:00:00+00:00', 'date': f'2026-09-{day:02d}',
            'references': [parent] if parent else [], 'in_reply_to': [parent] if parent else [],
            'link': dashboard.lore_link(mid)}


def record(messages):
    return {'title': 'net: example', 'messages': messages, 'osv_candidates': []}


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        self.original = message('v1', '[PATCH] net: example', 'Patch rationale.\nFixes: ' + 'a' * 40, author=True)

    def analyze(self, *replies):
        return analyze([self.original, *replies], dashboard.DEFAULT_EMAIL)

    def test_review_and_acceptance_are_independent(self):
        result = self.analyze(message('r', 'Re: [PATCH] net: example', 'Reviewed-by: R <r@example.org>', 2),
                              message('a', 'Re: [PATCH] net: example', 'This patch was applied to netdev/net.git (main)', 3))
        self.assertTrue(result['signals']['applied'])
        self.assertTrue(result['signals']['reviewed'])
        self.assertFalse(result['signals']['mainline'])

    def test_archive_counts_accepted_credits_without_personal_todos(self):
        tag = 'Suggested-by: Runyu Xiao <RUNYU.XIAO@SEU.EDU.CN>'
        report = tag.replace('Suggested-by', 'Reported-by')
        diff = '\n---\ndiff --git a/example.c b/example.c\n'
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'public.mbox'
            with closing(mailbox.mbox(path)) as archive:
                for mid, subject, body in (
                    ('credit', '[PATCH net v1] net: suggestion', tag + '\n' + report + diff),
                    ('accepted', 'Re: [PATCH net v1] net: suggestion', 'Applied, thanks.'),
                    ('report', '[PATCH] net: report', report + diff),
                    ('quote', '[PATCH] net: quoted credit', '> ' + tag + diff),
                    ('other', '[PATCH] net: other address', tag.replace('@', '+other@') + diff),
                    ('after-diff', '[PATCH] net: diff text', diff + tag),
                    ('cover', '[PATCH 0/2] net: cover', tag + diff),
                    ('reply', 'Re: [PATCH] net: isolated reply', tag + diff),
                ):
                    archive.add(f'From: Reviewer <reviewer@example.org>\nMessage-ID: <{mid}>\n'
                                f'Subject: {subject}\n\n{body}')
            records, _ = dashboard.parse_archive(path, dashboard.DEFAULT_EMAIL)

        by_title = {r['title']: r for r in records}
        self.assertEqual(set(by_title), {'net: suggestion', 'net: report'})
        reported = by_title['net: report']
        self.assertEqual(reported['status'], 'Reported-by')
        self.assertTrue(reported['signals']['reported_by'])
        self.assertFalse(reported['signals']['applied'])
        entry = by_title['net: suggestion']
        self.assertTrue(entry['credit_only'])
        self.assertTrue(entry['signals']['suggested_by'])
        self.assertTrue(entry['signals']['applied'])
        self.assertEqual(entry['acceptance_basis'], 'mail_confirmation')
        self.assertEqual(dashboard.applied_submissions(records, [])['total'], 1)
        self.assertIn(('suggested_by', 'credit'), [(e['kind'], e['message_id']) for e in entry['events']])
        self.assertIn(('reported_by', 'credit'), [(e['kind'], e['message_id']) for e in entry['events']])
        self.assertIn(('applied', 'accepted'), [(e['kind'], e['message_id']) for e in entry['events']])
        self.assertEqual(topics({'records': records}), {})

    def test_suggestion_credit_alone_or_on_older_revision_does_not_count(self):
        diff = '\n---\ndiff --git a/example.c b/example.c\n'
        v1 = message('v1', '[PATCH v1] net: example',
                     f'Suggested-by: Runyu Xiao <{dashboard.DEFAULT_EMAIL}>' + diff)
        v2 = message('v2', '[PATCH v2] net: example', 'Rationale.' + diff, 2)
        accepted = message('a', 'Re: [PATCH v2] net: example', 'Applied, thanks.', 3, parent='v2')
        for messages in ([v1], [v1, v2, accepted]):
            with self.subTest(messages=len(messages)):
                result = analyze(messages, dashboard.DEFAULT_EMAIL)
                self.assertTrue(result['signals']['suggested_by'])
                self.assertFalse(result['signals']['applied'])
                self.assertEqual(result['status'], 'Suggested-by')

    def test_stable_failure_does_not_erase_acceptance(self):
        result = self.analyze(message('a', 'Re: [PATCH] net: example', 'Applied to net.', 2),
                              message('f', 'FAILED: patch "[PATCH] net: example" failed to apply to 6.1-stable tree',
                                      'The patch does not apply to the 6.1-stable tree.', 3))
        self.assertEqual(result['status'], 'Applied')
        self.assertEqual(result['attention_items'][0]['scope'], 'stable:6.1')
        self.assertEqual(result['attention_items'][0]['message_id'], 'f')

    def test_later_acceptance_resolves_same_branch_failure(self):
        result = self.analyze(message('f', 'Re: [PATCH] net: example', 'Not applied.', 2),
                              message('a', 'Re: [PATCH] net: example', 'Applied, thanks.', 3))
        self.assertEqual(result['status'], 'Applied')
        self.assertFalse(result['has_attention'])

    def test_new_version_keeps_old_review_and_feedback_in_history(self):
        result = self.analyze(message('r', 'Re: [PATCH] net: example', 'Please resend.\nReviewed-by: R <r@example.org>', 2, parent='v1'),
                              message('v2', '[PATCH v2] net: example', 'Updated patch.', 3, author=True))
        self.assertEqual(result['latest_version'], 2)
        self.assertFalse(result['has_attention'])
        self.assertFalse(result['signals']['reviewed'])
        self.assertTrue(any(e['kind'] == 'attention' for e in result['events']))

    def test_identical_new_version_inherits_applied_and_ignores_stale_apply_failure(self):
        diff = ('diff --git a/example.c b/example.c\nindex 1111111..2222222 100644\n'
                '--- a/example.c\n+++ b/example.c\n@@ -1 +1 @@\n-old\n+new\n')
        self.original['body'] = 'Patch rationale.\n---\n' + diff
        applied = message('applied-v1', 'Re: [PATCH] net: example',
                          'This patch was applied to netdev/net.git (main)', 2, parent='v1')
        v2 = message('v2', '[PATCH v2] net: example',
                     'Patch rationale.\nTested-by: T <t@example.org>\n---\n' + diff,
                     3, author=True)
        failure = message('failure', 'RE: [PATCH v2] net: example',
                          "The patches couldn't be applied to the current HEAD.\n"
                          'error: example.c: patch does not apply', 4, parent='v2')

        result = analyze([self.original, applied, v2, failure], dashboard.DEFAULT_EMAIL)

        self.assertEqual(result['status'], 'Applied')
        self.assertTrue(result['signals']['applied'])
        self.assertTrue(result['signals']['tested'])
        self.assertFalse(result['has_attention'])
        self.assertEqual(result['branch_states'][0]['kind'], 'applied')
        self.assertEqual(result['branch_states'][0]['version'], 1)
        self.assertTrue(any(e['kind'] == 'attention' for e in result['events']))

    def test_changed_new_version_does_not_inherit_applied(self):
        base_diff = ('diff --git a/example.c b/example.c\nindex 1111111..2222222 100644\n'
                     '--- a/example.c\n+++ b/example.c\n@@ -1 +1 @@\n-old\n+new\n')
        changed_diff = base_diff + '@@ -10 +10 @@\n-before\n+after\n'
        self.original['body'] = 'Patch rationale.\n---\n' + base_diff
        applied = message('applied-v1', 'Re: [PATCH] net: example',
                          'This patch was applied to netdev/net.git (main)', 2, parent='v1')
        v2 = message('v2', '[PATCH v2] net: example', 'Patch rationale.\n---\n' + changed_diff,
                     3, author=True)

        result = analyze([self.original, applied, v2], dashboard.DEFAULT_EMAIL)

        self.assertEqual(result['status'], 'Submitted')
        self.assertFalse(result['signals']['applied'])

    def test_reply_with_changed_subject_inherits_parent_version(self):
        result = self.analyze(message('v2', '[PATCH v2] net: example', 'Updated patch.', 2, author=True),
                              message('a', 'Thanks', 'Applied, thanks.', 3, parent='v2'))
        self.assertTrue(result['signals']['applied'])
        self.assertEqual(result['events'][-1]['version'], 2)

    def test_hypothetical_quoted_and_code_text_do_not_imply_acceptance(self):
        self.original['body'] = 'This pattern is applied elsewhere.\n---\ndiff --git a/a b/a\n+/* queued for cleanup */'
        result = self.analyze(message('r', 'Re: [PATCH] net: example',
                                      '> Applied, thanks.\nIf your patch is applied to the wrong tree, tell us.\nThis patch can be applied directly.', 2))
        self.assertFalse(result['signals']['applied'])

    def test_real_ath12k_queue_description_is_not_acceptance(self):
        result = self.analyze(message('review', 'Re: [PATCH] net: example',
            'I propose a better commit message.\nAdd a check in the timeout worker so that if it was already\n'
            'queued before finish_queued was set, it exits without aborting a scan\nthat is already finishing.', 2))
        self.assertFalse(result['signals']['applied'])

    def test_completed_announcements_with_wrapped_destination(self):
        for body in ('Applied to\n\nhttps://git.kernel.org/tree for-next', 'Applied now. Thanks.',
                     'This series was applied to netdev/net.git (main)', 'Queued for fixes, thanks!'):
            with self.subTest(body=body):
                self.assertTrue(self.analyze(message('a', 'Re: [PATCH] net: example', body, 2))['signals']['applied'])

    def test_suggestions_and_other_work_are_not_acceptance(self):
        for body in ('This patch can be applied to net directly.', 'applied elsewhere.',
                     'queued for freeing', 'The other implementation was merged into driver-core-next already.'):
            with self.subTest(body=body):
                self.assertFalse(self.analyze(message('a', 'Re: [PATCH] net: example', body, 2))['signals']['applied'])

    def proof(self, **changes):
        proof = {'sha': 'b' * 40, 'title': 'net: example', 'mainline_ancestor': True,
                 'merge_base': 'b' * 40, 'head_sha': 'c' * 40, 'behind_by': 0,
                 'author_email': dashboard.DEFAULT_EMAIL, 'author': 'Runyu Xiao',
                 'authored_by_user': True, 'signed_off_by_user': True,
                 'committed_at': '2026-09-03T10:00:00Z', 'checked_at': '2026-09-14T10:00:00Z',
                 'source': 'https://github.com/torvalds/linux/commit/' + 'b' * 40}
        proof.update(changes)
        return {'author_email': dashboard.DEFAULT_EMAIL, 'head_sha': 'c' * 40, 'commits': [proof]}

    def verified_record(self, snapshot):
        row = {**record([self.original]), **self.analyze()}
        return apply_verifications([row], snapshot, dashboard.DEFAULT_EMAIL)[0]

    def test_mainline_proof_restores_patch_without_applied_mail(self):
        row = self.verified_record(self.proof())
        self.assertTrue(row['signals']['applied'])
        self.assertTrue(row['signals']['mainline'])
        self.assertEqual(row['acceptance_basis'], 'mainline_verified')
        self.assertIsNone(row['events'][-1]['message_id'])

    def test_foreign_authored_same_title_is_not_our_acceptance(self):
        row = self.verified_record(self.proof(author_email='other@example.org', authored_by_user=False, signed_off_by_user=False))
        self.assertFalse(row['signals']['applied'])
        self.assertEqual(row['related_mainline_commits'][0]['attribution'], 'other_author')

    def test_signed_off_contribution_is_labeled_separately(self):
        row = self.verified_record(self.proof(author_email='other@example.org', authored_by_user=False))
        self.assertTrue(row['signals']['applied'])
        self.assertEqual(row['mainline_commits'][0]['attribution'], 'signed_off')

    def test_unproven_or_unrelated_commit_cannot_change_status(self):
        for change in ({'mainline_ancestor': False}, {'merge_base': 'd' * 40}, {'behind_by': 1},
                       {'head_sha': 'd' * 40}, {'title': 'net: another patch'}):
            with self.subTest(change=change):
                self.assertFalse(self.verified_record(self.proof(**change))['signals']['applied'])

    def test_mainline_proof_preserves_stable_attention(self):
        failure = message('f', 'FAILED: patch "net: example" failed to apply to 6.1-stable tree',
                          'The patch does not apply to the 6.1-stable tree.', 4)
        row = {**record([self.original, failure]), **self.analyze(failure)}
        apply_verifications([row], self.proof(), dashboard.DEFAULT_EMAIL)
        self.assertTrue(row['signals']['mainline'])
        self.assertEqual(row['attention_items'][0]['scope'], 'stable:6.1')

    def test_commit_link_matches_renamed_original_not_backport_title(self):
        for host in ('lore.kernel.org/all/', 'patch.msgid.link/'):
            with self.subTest(host=host):
                mail = {**self.original, 'message_id': 'v1@example.org'}
                original = {**record([mail]), **analyze([mail], dashboard.DEFAULT_EMAIL)}
                stable = message('stable', '[PATCH 6.1] net: renamed', 'Backport', 2)
                backport = {**record([stable]), **analyze([stable], dashboard.DEFAULT_EMAIL), 'title': 'net: renamed'}
                snapshot = self.proof(title='net: renamed', message='Link: https://' + host + 'v1@example.org')
                apply_verifications([original, backport], snapshot, dashboard.DEFAULT_EMAIL)
                self.assertTrue(original['signals']['mainline'])
                self.assertFalse(backport['signals']['mainline'])

    def test_untrusted_or_non_trailer_link_does_not_match_renamed_patch(self):
        for link in ('Link: https://example.org/v1', 'See https://lore.kernel.org/all/v1'):
            self.assertFalse(self.verified_record(self.proof(title='net: renamed', message=link))['signals']['applied'])

    def test_verified_patch_id_matches_rename_but_rejects_changed_diff(self):
        body = ('diff --git a/file b/file\n--- a/file\n+++ b/file\n'
                '@@ -1 +1 @@\n-old\n+new\n')
        from applied_evidence import stable_patch_id
        snapshot = self.proof(title='net: renamed')
        snapshot['verified_mail_matches'] = [{'sha': 'b' * 40, 'message_id': 'v1',
            'method': 'git-patch-id-stable', 'patch_id': stable_patch_id(body)}]
        for changed in (False, True):
            mail = {**self.original, 'body': body.replace('+new', '+different') if changed else body}
            row = {**record([mail]), **analyze([mail], dashboard.DEFAULT_EMAIL)}
            apply_verifications([row], snapshot, dashboard.DEFAULT_EMAIL)
            self.assertEqual(row['signals']['mainline'], not changed)

    def reversal(self, sha='d' * 40, target='b' * 40, **changes):
        proof = self.proof(sha=sha, merge_base=sha, title='Revert "net: example"',
            authored_by_user=False, signed_off_by_user=False, author_email='reviewer@example.org',
            source='https://github.com/torvalds/linux/commit/' + sha,
            committed_at='2026-09-04T10:00:00Z')['commits'][0]
        proof.update(reverts_commit=target, message='This reverts commit ' + target + '.')
        proof.update(changes)
        return proof

    def test_verified_revert_overrides_historical_acceptance_and_keeps_evidence(self):
        accepted = message('a', 'Re: [PATCH] net: example', 'Applied to net-next.', 2)
        row = {**record([self.original, accepted]), **self.analyze(accepted)}
        snapshot = {**self.proof(), 'reverts': [self.reversal()]}
        apply_verifications([row], snapshot, dashboard.DEFAULT_EMAIL)
        self.assertEqual(row['status'], 'Reverted')
        self.assertFalse(row['signals']['applied'])
        self.assertFalse(row['signals']['mainline'])
        self.assertTrue(row['signals']['mainline_history'])
        self.assertTrue(row['signals']['reverted'])
        self.assertEqual(row['acceptance_basis'], 'reverted_verified')
        self.assertEqual({e['kind'] for e in row['events']}, {'submitted', 'applied', 'mainline_verified', 'mainline_revert'})
        self.assertEqual(next(e for e in row['branch_states'] if e['scope'] == 'mainline')['kind'], 'reverted')

    def test_revert_request_or_submission_does_not_confirm_reversal(self):
        for body in ('Could either of you please share a formal revert?',
                     '- [PATCH net-next] Revert "net: example"', 'I will revert this patch.'):
            request = message('r', 'Re: [PATCH] net: example', body, 4)
            row = {**record([self.original, request]), **self.analyze(request)}
            apply_verifications([row], self.proof(), dashboard.DEFAULT_EMAIL)
            self.assertEqual(row['status'], 'Applied')
            self.assertFalse(row['signals']['reverted'])

    def test_unverified_unrelated_or_inconsistent_reversal_is_ignored(self):
        for changes in ({'mainline_ancestor': False}, {'head_sha': 'e' * 40}, {'behind_by': 1},
                        {'merge_base': 'e' * 40}, {'reverts_commit': 'e' * 40},
                        {'message': 'Please revert commit ' + 'b' * 40}):
            with self.subTest(changes=changes):
                row = self.verified_record({**self.proof(), 'reverts': [self.reversal(**changes)]})
                self.assertEqual(row['status'], 'Applied')
                self.assertFalse(row['revert_commits'])

    def test_revert_of_revert_restores_original_and_retains_both_reversals(self):
        snapshot = {**self.proof(), 'reverts': [self.reversal(), self.reversal('e' * 40, 'd' * 40,
                    committed_at='2026-09-05T10:00:00Z')]}
        row = self.verified_record(snapshot)
        self.assertEqual(row['status'], 'Applied')
        self.assertTrue(row['signals']['mainline'])
        self.assertEqual(len(row['revert_commits']), 2)
        self.assertFalse(row['revert_commits'][0]['effective'])

    def test_new_verified_replacement_is_not_erased_by_revert_of_old_sha(self):
        snapshot = self.proof()
        snapshot['commits'].extend(self.proof(sha='f' * 40, merge_base='f' * 40,
                                            committed_at='2026-09-06T10:00:00Z')['commits'])
        snapshot['reverts'] = [self.reversal()]
        row = self.verified_record(snapshot)
        self.assertEqual(row['status'], 'Applied')
        self.assertEqual([p['reverted'] for p in row['mainline_commits']], [True, False])

    def test_reanalysis_preserves_reverted_status_without_duplicate_events(self):
        payload = {'author_email': dashboard.DEFAULT_EMAIL, 'records': [record([self.original])]}
        with patch.object(dashboard, 'load_verifications', return_value={**self.proof(), 'reverts': [self.reversal()]}):
            first = dashboard.upgrade_payload(payload)
            second = dashboard.upgrade_payload(copy.deepcopy(first))
        self.assertEqual(first['records'], second['records'])
        self.assertEqual(second['signal_counts']['applied'], 0)
        self.assertEqual(second['applied_audit']['reverted_topics'], 1)
        self.assertEqual(second['applied_audit']['mainline_history_topics'], 1)

    def test_stable_submission_has_its_own_scope_and_is_not_mainline(self):
        result = self.analyze(message('s', '[PATCH 6.1 1/1] net: example', 'Stable review patch.', 2))
        self.assertEqual(result['kind'], 'patch')
        self.assertFalse(result['signals']['mainline'])

    def test_commit_roles_and_short_kernel_links(self):
        refs = commit_references([self.original, message('a', 'Re: [PATCH] net: example',
                    'Applied.\nhttps://git.kernel.org/netdev/net/c/' + 'b' * 12 + '\n[ Upstream commit ' + 'c' * 40 + ' ]', 2)])
        self.assertEqual({r['role'] for r in refs}, {'introduced_by', 'patch_commit', 'upstream_fix'})

    def test_backport_submission_updates_failure_without_claiming_acceptance(self):
        result = self.analyze(message('f', 'FAILED: patch "net: example" failed to apply to 6.1-stable tree',
                                      'The patch does not apply to the 6.1-stable tree.', 2),
                              message('b', '[PATCH 6.1.y 1/1] net: example', 'Backport for stable.', 3))
        self.assertEqual(result['attention_items'][0]['reason'], 'backport_pending')
        self.assertEqual(result['attention_items'][0]['message_id'], 'b')
        self.assertFalse(result['signals']['applied'])

    def test_merge_failure_preserves_every_message_and_alias(self):
        one = record([self.original, message('a', 'Re: [PATCH] net: example', 'Applied.\ncommit ' + 'b' * 40, 2)])
        failure = {'id': 'old-failure-id', 'title': 'net: example" failed to apply to 6.1-stable tree',
                   'messages': [message('f', 'FAILED: patch "[PATCH] net: example" failed to apply to 6.1-stable tree',
                                        'commit ' + 'b' * 40, 3)]}
        records = dashboard.enrich_records([one, failure])
        self.assertEqual(len(records), 1)
        self.assertEqual(len(records[0]['messages']), 3)
        self.assertIn('old-failure-id', records[0]['aliases'])

    def test_change_history_survives_unchanged_import_and_body_completion_counts(self):
        first = dashboard.build_payload('one', [record([self.original])], 1)
        updated = record([self.original, message('r', 'Re: [PATCH] net: example', 'Reviewed-by: R <r@example.org>', 2)])
        second = dashboard.build_payload('two', [updated], 2, previous=first)
        third = dashboard.build_payload('three', [updated], 2, previous=second)
        self.assertEqual(third['check_result'], 'unchanged')
        self.assertEqual(third['last_changes'], second['last_changes'])
        completed = copy.deepcopy(updated)
        completed['messages'][1]['body'] += '\nAdditional context.'
        fourth = dashboard.build_payload('four', [completed], 2, previous=third)
        self.assertEqual(fourth['last_import']['updated_messages'], 1)

    def test_osv_errors_are_not_empty_success_or_verified_fix(self):
        rows = [record([self.original, message('a', 'Re: [PATCH] net: example', 'Applied.\ncommit ' + 'b' * 40, 2)])]
        snapshot = {'records': {dashboard.enrich_records(rows)[0]['id']: {
            'at': '2026-09-15T00:00:00+00:00', 'commits': ['b' * 40],
            'state': 'error', 'errors': ['b' * 40], 'candidates': []}}}
        with patch.object(dashboard.cve_checks, 'check', return_value=snapshot) as query:
            payload = dashboard.build_payload('one', rows, 2, online_cves=True)
        self.assertEqual(list(dashboard.cve_checks.targets(query.call_args.args[0]).values()), [['b' * 40]])
        self.assertEqual(payload['records'][0]['cve_state'], 'error')

    def test_unchanged_check_publishes_only_small_status_file(self):
        with tempfile.TemporaryDirectory() as root:
            source, site = Path(root) / 'local.html', Path(root) / 'docs/index.html'
            initial = dashboard.build_payload('one', [record([self.original])], 1)
            initial['last_checked_at'] = '2026-09-14T18:10:00+09:00'
            dashboard.save_report(source, initial)
            with patch.object(build_pages, 'SITE', site):
                build_pages.build(report=source)
                before = site.read_bytes()
                initial['last_checked_at'] = '2026-09-14T18:00:00+08:00'
                initial['revision'] = 'new-check'
                initial['check_result'] = 'unchanged'
                dashboard.save_report(source, initial)
                build_pages.build(report=source)
                self.assertEqual(before, site.read_bytes())
                sync = json.loads(site.with_name('sync-status.json').read_text(encoding='utf-8'))
                self.assertEqual(sync['last_checked_at'], initial['last_checked_at'])
                build_pages.build(sync_error='Human verification required')
                self.assertEqual(before, site.read_bytes())
                self.assertEqual(json.loads(site.with_name('sync-status.json').read_text(encoding='utf-8'))['check_result'], 'error')

    def test_evidence_rebuild_preserves_latest_lore_failure(self):
        with tempfile.TemporaryDirectory() as root:
            site = Path(root) / 'index.html'
            payload = dashboard.build_payload('one', [record([self.original])], 1)
            dashboard.save_report(site, payload)
            failure = {'last_checked_at': '2099-01-01T09:00:00+08:00',
                       'check_result': 'error', 'error': 'Lore unavailable'}
            site.with_name('sync-status.json').write_text(json.dumps(failure), encoding='utf-8')
            with patch.object(build_pages, 'SITE', site):
                build_pages.build(report=site)
            sync = json.loads(site.with_name('sync-status.json').read_text(encoding='utf-8'))
            self.assertEqual(sync['last_checked_at'], failure['last_checked_at'])
            self.assertEqual(sync['error'], failure['error'])
            self.assertEqual(sync['check_result'], 'error')


if __name__ == '__main__':
    unittest.main(verbosity=2)
