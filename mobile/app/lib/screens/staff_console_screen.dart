import 'package:flutter/material.dart';
import 'package:supabase_flutter/supabase_flutter.dart';
import 'package:video_player/video_player.dart';

import '../theme/nipto_theme.dart';

typedef StaffAccountRpc =
    Future<dynamic> Function(String function, {Map<String, dynamic>? params});

class StaffConsoleScreen extends StatefulWidget {
  const StaffConsoleScreen({super.key});

  @override
  State<StaffConsoleScreen> createState() => _StaffConsoleScreenState();
}

class _StaffConsoleScreenState extends State<StaffConsoleScreen>
    with SingleTickerProviderStateMixin {
  late final TabController _tabs;
  late Future<bool> _access;
  bool _busy = false;

  SupabaseClient get _client => Supabase.instance.client;

  Future<dynamic> _rpc(String function, {Map<String, dynamic>? params}) =>
      _client.rpc(function, params: params);

  @override
  void initState() {
    super.initState();
    _tabs = TabController(length: 4, vsync: this);
    _access = _checkAccess();
  }

  Future<bool> _checkAccess() async => await _rpc('staff_can_access') == true;

  Future<List<Map<String, dynamic>>> _load(
    String function,
    Map<String, dynamic> params,
  ) async {
    final result = await _rpc(function, params: params);
    return (result as List)
        .map((row) => Map<String, dynamic>.from(row as Map))
        .toList();
  }

  Future<void> _refresh() async {
    setState(() {});
  }

  @override
  void dispose() {
    _tabs.dispose();
    super.dispose();
  }

  Future<String?> _askNote(String title, String hint) async {
    final controller = TextEditingController();
    final result = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(title),
        content: TextField(
          controller: controller,
          maxLength: 2000,
          minLines: 2,
          maxLines: 4,
          decoration: InputDecoration(hintText: hint),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () =>
                Navigator.pop(dialogContext, controller.text.trim()),
            child: const Text('Continue'),
          ),
        ],
      ),
    );
    controller.dispose();
    return result;
  }

  Future<void> _act(Future<dynamic> Function() action) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await action();
      if (!mounted) return;
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(const SnackBar(content: Text('Review action saved.')));
      setState(() {});
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Could not save this review action. Check staff access and retry.',
          ),
        ),
      );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _feedback(Map<String, dynamic> row, String status) async {
    final response = await _askNote(
      'Update feedback',
      'Optional response visible to the user',
    );
    if (response == null || !mounted) return;
    final note = await _askNote('Internal note', 'Optional staff-only note');
    if (note == null || !mounted) return;
    await _act(
      () => _rpc(
        'staff_review_feedback',
        params: {
          'p_feedback_id': row['id'],
          'p_status': status,
          'p_response_message': response.isEmpty ? null : response,
          'p_staff_note': note.isEmpty ? null : note,
        },
      ),
    );
  }

  Future<void> _appealDecision(
    Map<String, dynamic> row,
    String decision,
  ) async {
    final note = await _askNote(
      decision == 'accepted' ? 'Accept appeal' : 'Reject appeal',
      'Optional decision note recorded in the audit log',
    );
    if (note == null || !mounted) return;
    await _act(
      () => _rpc(
        'staff_review_feedback_appeal',
        params: {
          'p_feedback_id': row['id'],
          'p_decision': decision,
          'p_staff_note': note.isEmpty ? null : note,
        },
      ),
    );
  }

  Future<void> _report(Map<String, dynamic> row, String status) async {
    final note = await _askNote('Review report', 'Optional resolution note');
    if (note == null || !mounted) return;
    await _act(
      () => _rpc(
        'staff_review_report',
        params: {
          'p_report_id': row['id'],
          'p_status': status,
          'p_resolution_note': note.isEmpty ? null : note,
        },
      ),
    );
  }

  Future<void> _content(Map<String, dynamic> row, String decision) async {
    final mediaState = row['media_state']?.toString() ?? 'not_enqueued';
    final needsOverride =
        decision == 'approved' &&
        mediaState != 'clean' &&
        mediaState != 'ready';
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          needsOverride
              ? 'Override media validation?'
              : decision == 'approved'
              ? 'Approve content?'
              : 'Reject content?',
        ),
        content: Text(
          needsOverride
              ? 'No scanner or processor verdict exists for this media '
                    '(validation: $mediaState). Approving requires an explicit '
                    'staff override after you personally review the object.'
              : 'This decision will be recorded in the staff audit log.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: Text(needsOverride ? 'Review and override' : 'Continue'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    final reason = await _askNote(
      'Moderation reason',
      'Optional reason recorded in the audit log',
    );
    if (reason == null || !mounted) return;
    await _act(
      () => _rpc(
        'staff_review_content',
        params: {
          'p_kind': row['content_type'],
          'p_content_id': row['content_id'],
          'p_decision': decision,
          'p_reason': reason.isEmpty ? null : reason,
          'p_override': needsOverride,
        },
      ),
    );
  }

  Widget _queue({
    required String function,
    required Map<String, dynamic> params,
    required Widget Function(Map<String, dynamic>) cardBuilder,
    required String emptyText,
  }) {
    return FutureBuilder<List<Map<String, dynamic>>>(
      future: _load(function, params),
      builder: (context, snapshot) {
        if (snapshot.connectionState == ConnectionState.waiting) {
          return const Center(child: CircularProgressIndicator());
        }
        if (snapshot.hasError) {
          return Center(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Text('Queue could not load.'),
                TextButton(
                  onPressed: () => setState(() {}),
                  child: const Text('Retry'),
                ),
              ],
            ),
          );
        }
        final rows = snapshot.data ?? [];
        if (rows.isEmpty) return Center(child: Text(emptyText));
        return RefreshIndicator(
          onRefresh: _refresh,
          child: ListView.separated(
            physics: const AlwaysScrollableScrollPhysics(),
            padding: const EdgeInsets.all(14),
            itemCount: rows.length,
            separatorBuilder: (_, __) => const SizedBox(height: 10),
            itemBuilder: (_, index) => cardBuilder(rows[index]),
          ),
        );
      },
    );
  }

  Widget _button(String label, VoidCallback callback) =>
      OutlinedButton(onPressed: _busy ? null : callback, child: Text(label));

  Widget _status(String value) => Chip(
    label: Text(value, style: const TextStyle(fontSize: 11)),
    visualDensity: VisualDensity.compact,
    backgroundColor: NiptoColors.violetSoft,
    side: BorderSide.none,
  );

  Widget _feedbackCard(Map<String, dynamic> row) {
    final appealStatus = row['appeal_status']?.toString() ?? 'none';
    final appealMessage = row['appeal_message']?.toString().trim() ?? '';
    final response = row['response_message']?.toString().trim() ?? '';
    final staffNote = row['staff_note']?.toString().trim() ?? '';
    final reviewedAt = row['reviewed_at']?.toString() ?? '';
    final rating = row['rating']?.toString();
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    row['subject']?.toString() ?? 'Feedback',
                    style: const TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
                _status(row['status']?.toString() ?? 'received'),
              ],
            ),
            Text(
              '@' +
                  (row['nipto_id']?.toString() ?? 'member') +
                  ' · ' +
                  (row['category']?.toString() ?? 'feedback') +
                  (rating == null ? '' : ' · $rating/5'),
            ),
            const SizedBox(height: 8),
            Text(row['message']?.toString() ?? ''),
            if (response.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text('Response: $response'),
            ],
            if (staffNote.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text('Staff note: $staffNote'),
            ],
            if (reviewedAt.isNotEmpty) ...[
              const SizedBox(height: 6),
              Text(
                'Reviewed: $reviewedAt',
                style: const TextStyle(color: NiptoColors.muted, fontSize: 11),
              ),
            ],
            if (appealStatus != 'none') ...[
              const SizedBox(height: 10),
              _status('appeal: $appealStatus'),
              if (appealMessage.isNotEmpty) ...[
                const SizedBox(height: 6),
                Text('Appeal: $appealMessage'),
              ],
              if (appealStatus == 'submitted') ...[
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  children: [
                    _button(
                      'Accept appeal',
                      () => _appealDecision(row, 'accepted'),
                    ),
                    _button(
                      'Reject appeal',
                      () => _appealDecision(row, 'rejected'),
                    ),
                  ],
                ),
              ],
            ],
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              children: [
                _button('Reviewing', () => _feedback(row, 'reviewing')),
                _button('Planned', () => _feedback(row, 'planned')),
                _button('Resolved', () => _feedback(row, 'resolved')),
                _button('Closed', () => _feedback(row, 'closed')),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _reportCard(Map<String, dynamic> row) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    row['reason']?.toString() ?? 'Safety report',
                    style: const TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
                _status(row['status']?.toString() ?? 'received'),
              ],
            ),
            Text(
              'Reporter: @' +
                  (row['reporter_nipto_id']?.toString() ?? 'member'),
            ),
            Text(
              'Reported account: @' +
                  (row['reported_nipto_id']?.toString() ?? 'unavailable'),
            ),
            if ((row['details']?.toString() ?? '').isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(row['details'].toString()),
            ],
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              children: [
                _button('Reviewing', () => _report(row, 'reviewing')),
                _button('Actioned', () => _report(row, 'actioned')),
                _button('Dismiss', () => _report(row, 'dismissed')),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _contentCard(Map<String, dynamic> row) {
    final kind = row['content_type']?.toString() ?? 'content';
    final mediaState = row['media_state']?.toString() ?? 'not_enqueued';
    final mediaError = row['media_error']?.toString() ?? '';
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              kind.toUpperCase() +
                  ' · @' +
                  (row['nipto_id']?.toString() ?? 'member'),
              style: const TextStyle(fontWeight: FontWeight.w800),
            ),
            const SizedBox(height: 8),
            Text(
              (row['caption']?.toString().isNotEmpty == true)
                  ? row['caption'].toString()
                  : 'No caption',
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              children: [
                _status('validation: $mediaState'),
                if (mediaError.isNotEmpty) _status('error: $mediaError'),
              ],
            ),
            const SizedBox(height: 10),
            StaffMediaPreview(
              bucket: kind == 'short' ? 'shorts' : 'posts',
              path: row['media_path']?.toString() ?? '',
              isVideo: row['media_type']?.toString() == 'video',
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              children: [
                _button('Approve', () => _content(row, 'approved')),
                _button('Reject', () => _content(row, 'rejected')),
              ],
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<bool>(
      future: _access,
      builder: (context, snapshot) {
        if (snapshot.connectionState == ConnectionState.waiting) {
          return const Scaffold(
            body: Center(child: CircularProgressIndicator()),
          );
        }
        if (snapshot.hasError || snapshot.data != true) {
          return Scaffold(
            appBar: AppBar(title: const Text('Staff tools')),
            body: const Center(
              child: Padding(
                padding: EdgeInsets.all(28),
                child: Text(
                  'Staff access is not enabled for this account.',
                  textAlign: TextAlign.center,
                ),
              ),
            ),
          );
        }
        return Scaffold(
          appBar: AppBar(
            title: const Text('Staff review'),
            bottom: TabBar(
              controller: _tabs,
              tabs: const [
                Tab(text: 'Feedback'),
                Tab(text: 'Reports'),
                Tab(text: 'Content'),
                Tab(text: 'Accounts'),
              ],
            ),
          ),
          body: Stack(
            children: [
              TabBarView(
                controller: _tabs,
                children: [
                  _queue(
                    function: 'staff_list_feedback',
                    params: {'p_status': null, 'p_limit': 50},
                    cardBuilder: _feedbackCard,
                    emptyText: 'No feedback is waiting for review.',
                  ),
                  _queue(
                    function: 'staff_list_reports',
                    params: {'p_limit': 50},
                    cardBuilder: _reportCard,
                    emptyText: 'No reports are waiting for review.',
                  ),
                  _queue(
                    function: 'staff_list_pending_content',
                    params: {'p_kind': 'all', 'p_limit': 50},
                    cardBuilder: _contentCard,
                    emptyText: 'No content is waiting for review.',
                  ),
                  StaffAccountControl(rpc: _rpc),
                ],
              ),
              if (_busy)
                const Positioned(
                  top: 0,
                  left: 0,
                  right: 0,
                  child: LinearProgressIndicator(),
                ),
            ],
          ),
        );
      },
    );
  }
}

class StaffAccountControl extends StatefulWidget {
  const StaffAccountControl({super.key, required this.rpc});

  final StaffAccountRpc rpc;

  @override
  State<StaffAccountControl> createState() => _StaffAccountControlState();
}

class _StaffAccountControlState extends State<StaffAccountControl> {
  final TextEditingController _identifier = TextEditingController();
  bool _busy = false;
  bool _failed = false;
  String? _message;
  Map<String, dynamic>? _account;

  @override
  void dispose() {
    _identifier.dispose();
    super.dispose();
  }

  String get _identifierText => _identifier.text.trim();

  Map<String, dynamic>? _firstRow(dynamic result) {
    if (result is List && result.isNotEmpty) {
      final first = result.first;
      if (first is Map) return Map<String, dynamic>.from(first);
    }
    if (result is Map && result.isNotEmpty) {
      return Map<String, dynamic>.from(result);
    }
    return null;
  }

  String _errorText(Object error) {
    if (error is PostgrestException) return error.message;
    final text = error.toString().trim();
    if (text.isEmpty) return 'Staff account action failed.';
    return text.replaceFirst('Exception: ', '');
  }

  void _show(String message, {required bool failed}) {
    if (!mounted) return;
    setState(() {
      _message = message;
      _failed = failed;
    });
  }

  Future<void> _lookup() async {
    if (_busy) return;
    final identifier = _identifierText;
    if (identifier.isEmpty) {
      _show('Enter a Nipto ID or user ID.', failed: true);
      return;
    }
    setState(() => _busy = true);
    try {
      final row = _firstRow(
        await widget.rpc(
          'staff_get_account_state_by_identifier',
          params: {'p_identifier': identifier},
        ),
      );
      if (row == null) {
        _show('Account not found.', failed: true);
        return;
      }
      if (!mounted) return;
      setState(() {
        _account = row;
        _message = 'Current state: ${row['account_state'] ?? 'unknown'}.';
        _failed = false;
      });
    } catch (error) {
      _show(_errorText(error), failed: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _setState(String state) async {
    if (_busy) return;
    final identifier = _identifierText;
    if (identifier.isEmpty) {
      _show('Enter a Nipto ID or user ID.', failed: true);
      return;
    }
    setState(() => _busy = true);
    try {
      final row = _firstRow(
        await widget.rpc(
          'staff_set_account_state_by_identifier',
          params: {'p_identifier': identifier, 'p_state': state},
        ),
      );
      if (row == null) {
        _show('Account state was not changed.', failed: true);
        return;
      }
      if (!mounted) return;
      setState(() {
        _account = row;
        _message = 'Account is now ${row['account_state'] ?? state}.';
        _failed = false;
      });
    } catch (error) {
      _show(_errorText(error), failed: true);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Widget _actionButton(String label, VoidCallback callback) =>
      OutlinedButton(onPressed: _busy ? null : callback, child: Text(label));

  @override
  Widget build(BuildContext context) {
    final state = _account?['account_state']?.toString();
    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Account controls',
                  style: TextStyle(fontWeight: FontWeight.w800),
                ),
                const SizedBox(height: 10),
                TextField(
                  key: const Key('staff-account-identifier'),
                  controller: _identifier,
                  enabled: !_busy,
                  decoration: const InputDecoration(
                    labelText: 'Nipto ID or user ID',
                    hintText: 'member_name or UUID',
                  ),
                  onSubmitted: (_) => _lookup(),
                ),
                if (state != null) ...[
                  const SizedBox(height: 8),
                  Chip(
                    label: Text('current state: $state'),
                    visualDensity: VisualDensity.compact,
                    backgroundColor: NiptoColors.violetSoft,
                    side: BorderSide.none,
                  ),
                ],
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    _actionButton('Check status', _lookup),
                    _actionButton('Restore', () => _setState('active')),
                    _actionButton('Suspend', () => _setState('suspended')),
                    _actionButton('Deactivate', () => _setState('deactivated')),
                  ],
                ),
                if (_message != null) ...[
                  const SizedBox(height: 12),
                  Text(
                    _message!,
                    key: const Key('staff-account-message'),
                    style: TextStyle(
                      color: _failed ? Colors.red.shade700 : NiptoColors.muted,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class StaffMediaPreview extends StatefulWidget {
  const StaffMediaPreview({
    super.key,
    required this.bucket,
    required this.path,
    required this.isVideo,
  });

  final String bucket;
  final String path;
  final bool isVideo;

  @override
  State<StaffMediaPreview> createState() => _StaffMediaPreviewState();
}

class _StaffMediaPreviewState extends State<StaffMediaPreview>
    with WidgetsBindingObserver {
  late Future<String> _signedUrl;
  VideoPlayerController? _video;
  bool _videoReady = false;
  bool _videoFailed = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _signedUrl = _createSignedUrl();
  }

  Future<String> _createSignedUrl() async {
    if (widget.path.isEmpty) throw StateError('Media path is missing');
    return Supabase.instance.client.storage
        .from(widget.bucket)
        .createSignedUrl(widget.path, 600);
  }

  Future<void> _initializeVideo(String url) async {
    if (_video != null || _videoFailed) return;
    final controller = VideoPlayerController.networkUrl(Uri.parse(url));
    _video = controller;
    try {
      await controller.initialize();
      await controller.setLooping(false);
      if (mounted) setState(() => _videoReady = true);
    } catch (_) {
      await controller.dispose();
      _video = null;
      if (mounted) setState(() => _videoFailed = true);
    }
  }

  Future<void> _toggleVideo() async {
    final controller = _video;
    if (controller == null || !controller.value.isInitialized) return;
    if (controller.value.isPlaying) {
      await controller.pause();
    } else {
      if (controller.value.position >= controller.value.duration) {
        await controller.seekTo(Duration.zero);
      }
      await controller.play();
    }
    if (mounted) setState(() {});
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed && _video?.value.isPlaying == true) {
      _video?.pause();
      if (mounted) setState(() {});
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _video?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<String>(
      future: _signedUrl,
      builder: (context, snapshot) {
        if (snapshot.connectionState == ConnectionState.waiting) {
          return const SizedBox(
            height: 120,
            child: Center(child: CircularProgressIndicator()),
          );
        }
        if (snapshot.hasError || !snapshot.hasData) {
          return const ListTile(
            leading: Icon(Icons.lock_outline_rounded),
            title: Text('Media preview unavailable'),
            dense: true,
          );
        }
        final url = snapshot.data!;
        if (!widget.isVideo) {
          return ClipRRect(
            borderRadius: BorderRadius.circular(12),
            child: Image.network(
              url,
              height: 220,
              width: double.infinity,
              fit: BoxFit.contain,
              errorBuilder: (_, __, ___) => const SizedBox(
                height: 120,
                child: Center(child: Text('Image preview unavailable')),
              ),
            ),
          );
        }
        _initializeVideo(url);
        final controller = _video;
        if (_videoFailed) {
          return const SizedBox(
            height: 120,
            child: Center(child: Text('Video preview unavailable')),
          );
        }
        if (!_videoReady || controller == null) {
          return const SizedBox(
            height: 160,
            child: Center(child: CircularProgressIndicator()),
          );
        }
        return GestureDetector(
          onTap: _toggleVideo,
          child: Container(
            height: 220,
            width: double.infinity,
            color: const Color(0xFF101C50),
            child: Stack(
              alignment: Alignment.center,
              children: [
                Center(
                  child: AspectRatio(
                    aspectRatio: controller.value.aspectRatio,
                    child: VideoPlayer(controller),
                  ),
                ),
                if (!controller.value.isPlaying)
                  const CircleAvatar(
                    backgroundColor: Color(0x99000000),
                    child: Icon(Icons.play_arrow_rounded, color: Colors.white),
                  ),
              ],
            ),
          ),
        );
      },
    );
  }
}
