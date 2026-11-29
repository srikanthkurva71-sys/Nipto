import 'package:flutter_test/flutter_test.dart';
import 'package:nipto/utils/nipto_feedback_presentation.dart';

void main() {
  final now = DateTime.utc(2026, 11, 28, 12);

  group('feedbackAppealLabel', () {
    test('maps every stored appeal state to a readable label', () {
      expect(feedbackAppealLabel('none'), 'No appeal');
      expect(feedbackAppealLabel('submitted'), 'Appeal submitted');
      expect(feedbackAppealLabel('accepted'), 'Appeal accepted');
      expect(feedbackAppealLabel('rejected'), 'Appeal rejected');
    });
  });

  group('feedbackCanAppeal', () {
    test('allows one appeal within 30 days of a final decision', () {
      expect(
        feedbackCanAppeal(
          status: 'closed',
          appealStatus: 'none',
          reviewedAt: now.subtract(const Duration(days: 29)),
          now: now,
        ),
        isTrue,
      );
    });

    test('rejects open feedback, repeat appeals and old decisions', () {
      expect(
        feedbackCanAppeal(
          status: 'reviewing',
          appealStatus: 'none',
          reviewedAt: now.subtract(const Duration(days: 1)),
          now: now,
        ),
        isFalse,
      );
      expect(
        feedbackCanAppeal(
          status: 'closed',
          appealStatus: 'submitted',
          reviewedAt: now.subtract(const Duration(days: 1)),
          now: now,
        ),
        isFalse,
      );
      expect(
        feedbackCanAppeal(
          status: 'resolved',
          appealStatus: 'none',
          reviewedAt: now.subtract(const Duration(days: 31)),
          now: now,
        ),
        isFalse,
      );
    });

    test('uses creation time when no staff review timestamp exists', () {
      expect(
        feedbackCanAppeal(
          status: 'closed',
          appealStatus: 'none',
          createdAt: now.subtract(const Duration(days: 2)),
          now: now,
        ),
        isTrue,
      );
    });
  });
}
