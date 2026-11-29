// Pure presentation rules shared by the user feedback screen and staff tools.
// Keeping these rules independent of Supabase and widget state makes the
// appeal window and labels directly testable.

String feedbackAppealLabel(String value) {
  switch (value) {
    case 'submitted':
      return 'Appeal submitted';
    case 'accepted':
      return 'Appeal accepted';
    case 'rejected':
      return 'Appeal rejected';
    default:
      return 'No appeal';
  }
}

bool feedbackCanAppeal({
  required String status,
  required String appealStatus,
  DateTime? reviewedAt,
  DateTime? createdAt,
  DateTime? now,
}) {
  if (status != 'resolved' && status != 'closed') return false;
  if (appealStatus != 'none') return false;
  final anchor = reviewedAt ?? createdAt;
  if (anchor == null) return false;
  final difference = (now ?? DateTime.now()).difference(anchor);
  return difference.inDays >= 0 && difference.inDays <= 30;
}
