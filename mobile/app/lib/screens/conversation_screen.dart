import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:image_picker/image_picker.dart';
import 'package:supabase_flutter/supabase_flutter.dart';
import 'package:url_launcher/url_launcher.dart';
import 'package:video_player/video_player.dart';

import '../services/nipto_media_service.dart';
import '../services/nipto_session_manager.dart';

import '../theme/nipto_theme.dart';
import 'call_screen.dart';

/// Explicit chat attachment types. Every entry maps to a canonical object key
/// extension, a storage MIME and a server-enforced byte limit.
enum ChatAttachmentKind { image, video, audio, file }

class ChatAttachmentInfo {
  const ChatAttachmentInfo({
    required this.extension,
    required this.mime,
    required this.kind,
    required this.maxBytes,
  });

  final String extension;
  final String mime;
  final ChatAttachmentKind kind;
  final int maxBytes;

  String get messageType => switch (kind) {
    ChatAttachmentKind.image => 'image',
    ChatAttachmentKind.video => 'video',
    ChatAttachmentKind.audio => 'audio',
    ChatAttachmentKind.file => 'file',
  };
}

const Map<String, ChatAttachmentInfo> chatAttachmentTypes =
    <String, ChatAttachmentInfo>{
      'jpg': ChatAttachmentInfo(
        extension: 'jpg',
        mime: 'image/jpeg',
        kind: ChatAttachmentKind.image,
        maxBytes: 10 * 1024 * 1024,
      ),
      'jpeg': ChatAttachmentInfo(
        extension: 'jpeg',
        mime: 'image/jpeg',
        kind: ChatAttachmentKind.image,
        maxBytes: 10 * 1024 * 1024,
      ),
      'png': ChatAttachmentInfo(
        extension: 'png',
        mime: 'image/png',
        kind: ChatAttachmentKind.image,
        maxBytes: 10 * 1024 * 1024,
      ),
      'webp': ChatAttachmentInfo(
        extension: 'webp',
        mime: 'image/webp',
        kind: ChatAttachmentKind.image,
        maxBytes: 10 * 1024 * 1024,
      ),
      'mp4': ChatAttachmentInfo(
        extension: 'mp4',
        mime: 'video/mp4',
        kind: ChatAttachmentKind.video,
        maxBytes: 25 * 1024 * 1024,
      ),
      'mp3': ChatAttachmentInfo(
        extension: 'mp3',
        mime: 'audio/mpeg',
        kind: ChatAttachmentKind.audio,
        maxBytes: 25 * 1024 * 1024,
      ),
      'm4a': ChatAttachmentInfo(
        extension: 'm4a',
        mime: 'audio/mp4',
        kind: ChatAttachmentKind.audio,
        maxBytes: 25 * 1024 * 1024,
      ),
      'pdf': ChatAttachmentInfo(
        extension: 'pdf',
        mime: 'application/pdf',
        kind: ChatAttachmentKind.file,
        maxBytes: 25 * 1024 * 1024,
      ),
      'txt': ChatAttachmentInfo(
        extension: 'txt',
        mime: 'text/plain',
        kind: ChatAttachmentKind.file,
        maxBytes: 1024 * 1024,
      ),
    };

String chatAttachmentDisplayName(String name) {
  final base = name.replaceAll(r'\', '/').split('/').last;
  return base.length > 200 ? base.substring(0, 200) : base;
}

ChatAttachmentInfo? chatAttachmentInfoForName(String name) {
  final normalized = chatAttachmentDisplayName(name).toLowerCase();
  final dot = normalized.lastIndexOf('.');
  if (dot < 0 || dot == normalized.length - 1) return null;
  return chatAttachmentTypes[normalized.substring(dot + 1)];
}

/// Canonical private object key enforced by the chat-media storage policy.
String chatMediaObjectPath({
  required String conversationId,
  required String ownerId,
  required int timestampMicroseconds,
  required String extension,
}) => '$conversationId/$ownerId/$timestampMicroseconds.$extension';

/// Delivery state derived only from real rows in public.message_receipts. A
/// receipt with no timestamp is not reported as delivered or read.
enum ChatDeliveryState { none, delivered, read }

class ChatReceiptSummary {
  const ChatReceiptSummary._(this.state, this.recipientCount);

  final ChatDeliveryState state;
  final int recipientCount;

  static const empty = ChatReceiptSummary._(ChatDeliveryState.none, 0);

  static ChatReceiptSummary fromRows(
    Iterable<Map<String, dynamic>> rows, {
    String? senderId,
  }) {
    var count = 0;
    var delivered = false;
    var read = false;
    for (final row in rows) {
      if (senderId != null && row['user_id'] == senderId) continue;
      count += 1;
      if (row['read_at'] != null) {
        read = true;
      } else if (row['delivered_at'] != null) {
        delivered = true;
      }
    }
    final state = read
        ? ChatDeliveryState.read
        : delivered
        ? ChatDeliveryState.delivered
        : ChatDeliveryState.none;
    return ChatReceiptSummary._(state, count);
  }

  String? get label => switch (state) {
    ChatDeliveryState.read => 'Read',
    ChatDeliveryState.delivered => 'Delivered',
    ChatDeliveryState.none => null,
  };
}

class _PendingChatAttachment {
  const _PendingChatAttachment({
    required this.info,
    required this.displayName,
    required this.payload,
  });

  final ChatAttachmentInfo info;
  final String displayName;
  final Object payload;
}

class _AttachmentButton {
  const _AttachmentButton({
    required this.kind,
    required this.tooltip,
    required this.icon,
  });

  final ChatAttachmentKind kind;
  final String tooltip;
  final IconData icon;
}

const List<_AttachmentButton> _attachmentButtons = <_AttachmentButton>[
  _AttachmentButton(
    kind: ChatAttachmentKind.image,
    tooltip: 'Attach photo',
    icon: Icons.image_outlined,
  ),
  _AttachmentButton(
    kind: ChatAttachmentKind.video,
    tooltip: 'Attach video',
    icon: Icons.videocam_outlined,
  ),
  _AttachmentButton(
    kind: ChatAttachmentKind.audio,
    tooltip: 'Attach audio',
    icon: Icons.audiotrack_outlined,
  ),
  _AttachmentButton(
    kind: ChatAttachmentKind.file,
    tooltip: 'Attach document',
    icon: Icons.insert_drive_file_outlined,
  ),
];

class ConversationScreen extends StatefulWidget {
  const ConversationScreen({
    super.key,
    required this.conversationId,
    required this.title,
    required this.subtitle,
    this.enableCalls = true,
  });

  final String conversationId;
  final String title;
  final String subtitle;
  final bool enableCalls;

  @override
  State<ConversationScreen> createState() => _ConversationScreenState();
}

class _ConversationScreenState extends State<ConversationScreen> {
  final _controller = TextEditingController();
  final _scrollController = ScrollController();
  final _picker = ImagePicker();
  final _media = NiptoMediaService();
  static const _messagePageSize = 50;
  final List<Map<String, dynamic>> _olderMessages = [];
  bool _sending = false;
  bool _loadingOlder = false;
  bool _hasMoreOlder = true;
  bool _markReadInFlight = false;
  bool _markReadAgain = false;
  String? _lastObservedNewestMessageId;
  late final Stream<List<Map<String, dynamic>>> _messagesStream;
  late final Stream<List<Map<String, dynamic>>> _receiptsStream;
  final Map<String, NiptoMediaStatus> _mediaStatusById =
      <String, NiptoMediaStatus>{};

  SupabaseClient get _client => Supabase.instance.client;

  @override
  void initState() {
    super.initState();
    _messagesStream = _client
        .from('messages')
        .stream(primaryKey: ['id'])
        .eq('conversation_id', widget.conversationId)
        .order('created_at', ascending: false)
        .order('id', ascending: false)
        .limit(_messagePageSize);
    // Supabase stream() loads the existing rows and then follows realtime
    // updates, so the labels only reflect rows that actually exist.
    _receiptsStream = _client
        .from('message_receipts')
        .stream(primaryKey: ['message_id', 'user_id'])
        .eq('conversation_id', widget.conversationId);
  }

  @override
  void dispose() {
    _controller.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  Future<void> _markIncomingRead() async {
    if (NiptoSessionManager.instance.userId == null) return;
    if (_markReadInFlight) {
      _markReadAgain = true;
      return;
    }

    _markReadInFlight = true;
    try {
      do {
        _markReadAgain = false;
        try {
          await _client.rpc(
            'mark_conversation_read',
            params: {'p_conversation_id': widget.conversationId},
          );
        } catch (_) {
          // A read receipt failure should not prevent the conversation from working.
        }
      } while (_markReadAgain && mounted);
    } finally {
      _markReadInFlight = false;
    }
  }

  Future<void> _loadOlderMessages(
    List<Map<String, dynamic>> latestMessages,
  ) async {
    if (_loadingOlder || !_hasMoreOlder) return;

    final cursor = _olderMessages.isNotEmpty
        ? _olderMessages.first
        : (latestMessages.isNotEmpty ? latestMessages.last : null);
    if (cursor == null) {
      setState(() => _hasMoreOlder = false);
      return;
    }

    final createdAt = cursor['created_at'] as String?;
    final id = cursor['id'] as String?;
    if (createdAt == null || id == null) return;

    final previousPixels = _scrollController.hasClients
        ? _scrollController.position.pixels
        : 0.0;
    final previousMaxExtent = _scrollController.hasClients
        ? _scrollController.position.maxScrollExtent
        : 0.0;

    setState(() {
      _loadingOlder = true;
    });

    try {
      final rows = await _client
          .from('messages')
          .select()
          .eq('conversation_id', widget.conversationId)
          .or(
            'created_at.lt.$createdAt,and(created_at.eq.$createdAt,id.lt.$id)',
          )
          .order('created_at', ascending: false)
          .order('id', ascending: false)
          .limit(_messagePageSize);

      final page = List<Map<String, dynamic>>.from(rows)
        ..sort((a, b) {
          final byDate = (a['created_at'] as String).compareTo(
            b['created_at'] as String,
          );
          return byDate != 0
              ? byDate
              : (a['id'] as String).compareTo(b['id'] as String);
        });

      if (!mounted) return;
      setState(() {
        final knownIds = _olderMessages.map((message) => message['id']).toSet();
        for (final message in page) {
          if (knownIds.add(message['id'])) {
            _olderMessages.add(message);
          }
        }
        _hasMoreOlder = rows.length == _messagePageSize;
        _loadingOlder = false;
      });

      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted || !_scrollController.hasClients) return;
        final addedExtent =
            _scrollController.position.maxScrollExtent - previousMaxExtent;
        _scrollController.jumpTo(
          (previousPixels + addedExtent).clamp(
            0.0,
            _scrollController.position.maxScrollExtent,
          ),
        );
      });
    } catch (_) {
      if (!mounted) return;
      setState(() => _loadingOlder = false);
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Older messages could not be loaded. Please try again.',
          ),
        ),
      );
    }
  }

  Future<void> _send() async {
    final text = _controller.text.trim();
    final userId = NiptoSessionManager.instance.userId;
    if (text.isEmpty || userId == null || _sending) return;

    setState(() => _sending = true);
    _controller.clear();
    try {
      await _client.from('messages').insert({
        'conversation_id': widget.conversationId,
        'sender_id': userId,
        'message_type': 'text',
        'body': text,
      });
    } catch (_) {
      if (!mounted) return;
      // Keep any text the user typed while the request was in flight. Restoring
      // the failed message by replacing the controller would silently discard it.
      final currentDraft = _controller.text;
      _controller.text = currentDraft.trim().isEmpty
          ? text
          : '$text\n$currentDraft';
      _controller.selection = TextSelection.collapsed(
        offset: _controller.text.length,
      );
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Message not sent. Please try again.')),
      );
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  void _showError(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(
      context,
    ).showSnackBar(SnackBar(content: Text(message)));
  }

  String _sizeErrorMessage(ChatAttachmentInfo info) {
    if (info.kind == ChatAttachmentKind.image) {
      return 'Choose an image smaller than 10 MB.';
    }
    if (info.mime == 'text/plain') {
      return 'Choose a text file smaller than 1 MB.';
    }
    return 'Choose a file smaller than 25 MB.';
  }

  Future<_PendingChatAttachment?> _pickImageAttachment() async {
    XFile? file;
    try {
      file = await _picker.pickImage(
        source: ImageSource.gallery,
        imageQuality: 88,
        maxWidth: 1800,
      );
    } catch (_) {
      _showError('Could not open your photo library. Please try again.');
      return null;
    }
    if (file == null || !mounted) return null;

    final info = chatAttachmentInfoForName(file.name);
    if (info == null || info.kind != ChatAttachmentKind.image) {
      _showError('Choose a JPG, PNG or WebP image.');
      return null;
    }
    final fileSize = await file.length();
    if (fileSize > info.maxBytes) {
      _showError(_sizeErrorMessage(info));
      return null;
    }
    return _PendingChatAttachment(
      info: info,
      displayName: chatAttachmentDisplayName(file.name),
      payload: File(file.path),
    );
  }

  Future<_PendingChatAttachment?> _pickAttachment(
    ChatAttachmentKind kind,
  ) async {
    final extensions = switch (kind) {
      ChatAttachmentKind.video => const <String>['mp4'],
      ChatAttachmentKind.audio => const <String>['mp3', 'm4a'],
      ChatAttachmentKind.file => const <String>['pdf', 'txt'],
      ChatAttachmentKind.image => const <String>[],
    };
    PlatformFile? file;
    try {
      file = await FilePicker.pickFile(
        type: FileType.custom,
        allowedExtensions: extensions,
      );
    } catch (_) {
      _showError('Could not open the file picker. Please try again.');
      return null;
    }
    if (file == null || !mounted) return null;

    final info = chatAttachmentInfoForName(file.name);
    if (info == null || info.kind != kind) {
      _showError('That file type cannot be sent in a chat.');
      return null;
    }

    late final Object payload;
    late final int byteLength;
    try {
      final reportedLength = await file.length();
      if (reportedLength != null && reportedLength > info.maxBytes) {
        _showError(_sizeErrorMessage(info));
        return null;
      }
      final path = file.path;
      if (path != null && path.isNotEmpty) {
        payload = File(path);
        byteLength = reportedLength ?? await File(path).length();
      } else {
        // Content URIs on mobile have no readable filesystem path. Reading the
        // bytes keeps the canonical upload path private and portable.
        final bytes = await file.readAsBytes();
        byteLength = bytes.length;
        payload = bytes;
      }
    } catch (_) {
      _showError('That file could not be read. Please try again.');
      return null;
    }
    if (!mounted) return null;
    if (byteLength > info.maxBytes) {
      _showError(_sizeErrorMessage(info));
      return null;
    }
    return _PendingChatAttachment(
      info: info,
      displayName: chatAttachmentDisplayName(file.name),
      payload: payload,
    );
  }

  Future<void> _attachImage() async {
    if (_sending || NiptoSessionManager.instance.userId == null) return;
    final attachment = await _pickImageAttachment();
    if (attachment == null || !mounted) return;
    await _sendAttachment(attachment);
  }

  Future<void> _attachAttachment(ChatAttachmentKind kind) async {
    if (_sending || NiptoSessionManager.instance.userId == null) return;
    final attachment = await _pickAttachment(kind);
    if (attachment == null || !mounted) return;
    await _sendAttachment(attachment);
  }

  void _onAttachmentButton(ChatAttachmentKind kind) {
    if (kind == ChatAttachmentKind.image) {
      _attachImage();
    } else {
      _attachAttachment(kind);
    }
  }

  Future<void> _sendAttachment(_PendingChatAttachment attachment) async {
    final userId = NiptoSessionManager.instance.userId;
    if (userId == null) return;

    final path = chatMediaObjectPath(
      conversationId: widget.conversationId,
      ownerId: userId,
      timestampMicroseconds: DateTime.now().microsecondsSinceEpoch,
      extension: attachment.info.extension,
    );

    setState(() => _sending = true);
    var uploaded = false;
    try {
      final payload = attachment.payload;
      if (payload is File) {
        await _client.storage
            .from('chat-media')
            .upload(
              path,
              payload,
              fileOptions: FileOptions(
                contentType: attachment.info.mime,
                upsert: false,
              ),
            );
      } else {
        await _client.storage
            .from('chat-media')
            .uploadBinary(
              path,
              payload as Uint8List,
              fileOptions: FileOptions(
                contentType: attachment.info.mime,
                upsert: false,
              ),
            );
      }
      uploaded = true;

      final inserted = await _client
          .from('messages')
          .insert({
            'conversation_id': widget.conversationId,
            'sender_id': userId,
            'message_type': attachment.info.messageType,
            'media_path': path,
            'body': attachment.info.kind == ChatAttachmentKind.image
                ? null
                : attachment.displayName,
          })
          .select('id');
      final messageId = inserted.isEmpty
          ? null
          : inserted.first['id'] as String?;

      try {
        // Best effort: the message is already stored. Validation can be
        // retried; a validator outage must not delete a referenced object.
        final status = await _media.enqueue('chat-media', path);
        if (messageId != null && mounted) {
          setState(() => _mediaStatusById[messageId] = status);
        }
      } catch (_) {
        // The private object remains referenced by the saved message.
      }
    } catch (_) {
      if (uploaded) {
        try {
          await _client.storage.from('chat-media').remove([path]);
        } catch (_) {
          // A failed cleanup leaves an inaccessible orphan, not a public file.
        }
      }
      _showError(
        '${attachment.info.kind.name[0].toUpperCase()}${attachment.info.kind.name.substring(1)} '
        'could not be sent. Check your connection and try again.',
      );
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _showMessageActions(Map<String, dynamic> message) async {
    final userId = NiptoSessionManager.instance.userId;
    if (userId == null ||
        message['sender_id'] != userId ||
        message['deleted_at'] != null) {
      return;
    }

    final messageId = message['id'] as String;
    final isText = message['message_type'] == 'text';
    final action = await showModalBottomSheet<String>(
      context: context,
      showDragHandle: true,
      builder: (sheetContext) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (isText)
              ListTile(
                leading: const Icon(Icons.edit_outlined),
                title: const Text('Edit message'),
                onTap: () => Navigator.pop(sheetContext, 'edit'),
              ),
            ListTile(
              leading: const Icon(
                Icons.delete_outline,
                color: NiptoColors.danger,
              ),
              title: const Text('Delete message'),
              onTap: () => Navigator.pop(sheetContext, 'delete'),
            ),
          ],
        ),
      ),
    );
    if (!mounted || action == null) return;

    if (action == 'edit' && isText) {
      final controller = TextEditingController(
        text: message['body'] as String? ?? '',
      );
      final updated = await showDialog<String>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          title: const Text('Edit message'),
          content: TextField(
            controller: controller,
            autofocus: true,
            maxLength: 10000,
            maxLines: 5,
            minLines: 1,
            decoration: const InputDecoration(hintText: 'Write a message…'),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialogContext),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () =>
                  Navigator.pop(dialogContext, controller.text.trim()),
              child: const Text('Save'),
            ),
          ],
        ),
      );
      controller.dispose();
      if (updated == null || updated.isEmpty || !mounted) return;

      try {
        await _client.rpc(
          'edit_own_message',
          params: {'p_message_id': messageId, 'p_body': updated},
        );
        for (final cached in _olderMessages) {
          if (cached['id'] == messageId) cached['body'] = updated;
        }
        if (mounted) setState(() {});
      } catch (_) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Message could not be edited. Please try again.'),
          ),
        );
      }
      return;
    }

    if (action == 'delete') {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          title: const Text('Delete this message?'),
          content: const Text(
            'The message will be removed for everyone in this conversation.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialogContext, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              style: FilledButton.styleFrom(
                backgroundColor: NiptoColors.danger,
              ),
              onPressed: () => Navigator.pop(dialogContext, true),
              child: const Text('Delete'),
            ),
          ],
        ),
      );
      if (confirmed != true || !mounted) return;

      final mediaPath = message['media_path'] as String?;
      try {
        await _client.rpc(
          'delete_own_message',
          params: {'p_message_id': messageId},
        );
        if (mediaPath != null) {
          try {
            await _client.storage.from('chat-media').remove([mediaPath]);
          } catch (_) {
            // The database removes the media reference first; inaccessible
            // orphaned objects can be removed by the retention cleanup job.
          }
        }
        for (final cached in _olderMessages) {
          if (cached['id'] == messageId) {
            cached['deleted_at'] = DateTime.now().toUtc().toIso8601String();
            cached['body'] = null;
            cached['media_path'] = null;
          }
        }
        if (mounted) setState(() {});
      } catch (_) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Message could not be deleted. Please try again.'),
          ),
        );
      }
    }
  }

  Future<void> _startCall(String mediaType) async {
    if (NiptoSessionManager.instance.userId == null) return;
    try {
      final result = await _client.rpc(
        'start_nipto_call',
        params: {
          'p_conversation_id': widget.conversationId,
          'p_media_type': mediaType,
        },
      );
      final rows = List<Map<String, dynamic>>.from(result as List);
      if (rows.isEmpty) throw StateError('Call could not be started.');
      final call = rows.first;
      if (!mounted) return;
      await Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => CallScreen(
            callId: call['call_id'] as String,
            mediaType: mediaType,
            isCaller: true,
            peerTitle: widget.title,
          ),
        ),
      );
    } catch (error) {
      if (!mounted) return;
      final message = error.toString().toLowerCase().contains('already active')
          ? 'A call is already active in this conversation.'
          : error.toString().toLowerCase().contains('permission')
          ? 'Call permission is unavailable.'
          : 'Could not start this call. Check the conversation and try again.';
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(message)));
    }
  }

  @override
  Widget build(BuildContext context) {
    final currentUserId = NiptoSessionManager.instance.userId;
    return Scaffold(
      appBar: AppBar(
        titleSpacing: 0,
        title: Row(
          children: [
            CircleAvatar(
              radius: 18,
              backgroundColor: NiptoColors.violetSoft,
              child: Text(
                widget.title.isNotEmpty
                    ? widget.title.substring(0, 1).toUpperCase()
                    : 'N',
                style: const TextStyle(
                  color: NiptoColors.violet,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ),
            const SizedBox(width: 11),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    widget.title,
                    style: const TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.w800,
                    ),
                  ),
                  Text(
                    widget.subtitle,
                    style: const TextStyle(
                      fontSize: 11,
                      color: NiptoColors.muted,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
        actions: [
          if (widget.enableCalls) ...[
            IconButton(
              tooltip: 'Voice call',
              onPressed: () => _startCall('audio'),
              icon: const Icon(Icons.call_outlined),
            ),
            IconButton(
              tooltip: 'Video call',
              onPressed: () => _startCall('video'),
              icon: const Icon(Icons.videocam_outlined),
            ),
          ],
        ],
      ),
      body: Column(
        children: [
          Expanded(
            child: StreamBuilder<List<Map<String, dynamic>>>(
              stream: _receiptsStream,
              builder: (context, receiptSnapshot) {
                final receiptsByMessage =
                    <String, List<Map<String, dynamic>>>{};
                if (receiptSnapshot.hasData) {
                  for (final row in receiptSnapshot.data!) {
                    final messageId = row['message_id'] as String?;
                    if (messageId == null) continue;
                    receiptsByMessage
                        .putIfAbsent(messageId, () => <Map<String, dynamic>>[])
                        .add(row);
                  }
                }
                return StreamBuilder<List<Map<String, dynamic>>>(
                  stream: _messagesStream,
                  builder: (context, snapshot) {
                    if (snapshot.hasError) {
                      return const Center(
                        child: Text(
                          'Messages could not be loaded.',
                          style: TextStyle(color: NiptoColors.muted),
                        ),
                      );
                    }
                    if (!snapshot.hasData) {
                      return const Center(child: CircularProgressIndicator());
                    }

                    final latestMessages = snapshot.data!;
                    if (latestMessages.length < _messagePageSize &&
                        _olderMessages.isEmpty) {
                      _hasMoreOlder = false;
                    }
                    final combinedById = <String, Map<String, dynamic>>{
                      for (final message in _olderMessages)
                        message['id'] as String: message,
                      for (final message in latestMessages)
                        message['id'] as String: message,
                    };
                    final messages = combinedById.values.toList()
                      ..sort((a, b) {
                        final byDate = (a['created_at'] as String).compareTo(
                          b['created_at'] as String,
                        );
                        return byDate != 0
                            ? byDate
                            : (a['id'] as String).compareTo(b['id'] as String);
                      });

                    final newestMessageId = latestMessages.isEmpty
                        ? null
                        : latestMessages.first['id'] as String?;
                    if (newestMessageId != null &&
                        _lastObservedNewestMessageId != newestMessageId) {
                      _lastObservedNewestMessageId = newestMessageId;
                      final shouldStayAtBottom =
                          !_scrollController.hasClients ||
                          _scrollController.position.maxScrollExtent -
                                  _scrollController.position.pixels <=
                              120;
                      WidgetsBinding.instance.addPostFrameCallback((_) {
                        if (!mounted) return;
                        _markIncomingRead();
                        if (shouldStayAtBottom &&
                            _scrollController.hasClients) {
                          _scrollController.jumpTo(
                            _scrollController.position.maxScrollExtent,
                          );
                        }
                      });
                    }

                    if (messages.isEmpty) {
                      return const Center(
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(
                              Icons.waving_hand_rounded,
                              size: 34,
                              color: NiptoColors.violet,
                            ),
                            SizedBox(height: 10),
                            Text(
                              'Say hello',
                              style: TextStyle(
                                fontWeight: FontWeight.w800,
                                fontSize: 18,
                              ),
                            ),
                            SizedBox(height: 5),
                            Text(
                              'Your conversation starts here.',
                              style: TextStyle(color: NiptoColors.muted),
                            ),
                          ],
                        ),
                      );
                    }

                    return ListView.builder(
                      controller: _scrollController,
                      padding: const EdgeInsets.fromLTRB(16, 18, 16, 20),
                      itemCount: messages.length + (_hasMoreOlder ? 1 : 0),
                      itemBuilder: (context, index) {
                        if (_hasMoreOlder && index == 0) {
                          return Center(
                            child: Padding(
                              padding: const EdgeInsets.only(bottom: 14),
                              child: TextButton.icon(
                                onPressed: _loadingOlder
                                    ? null
                                    : () => _loadOlderMessages(latestMessages),
                                icon: _loadingOlder
                                    ? const SizedBox(
                                        width: 16,
                                        height: 16,
                                        child: CircularProgressIndicator(
                                          strokeWidth: 2,
                                        ),
                                      )
                                    : const Icon(Icons.history_rounded),
                                label: Text(
                                  _loadingOlder
                                      ? 'Loading earlier messages…'
                                      : 'Load earlier messages',
                                ),
                              ),
                            ),
                          );
                        }
                        final messageIndex = index - (_hasMoreOlder ? 1 : 0);
                        final message = messages[messageIndex];
                        final messageId = message['id'] as String?;
                        final mine = message['sender_id'] == currentUserId;
                        final deleted = message['deleted_at'] != null;
                        final mediaPath = deleted
                            ? null
                            : message['media_path'] as String?;
                        final messageType = message['message_type'] as String?;
                        final attachmentInfo = mediaPath == null
                            ? null
                            : chatAttachmentInfoForName(mediaPath);
                        final isImage =
                            mediaPath != null &&
                            messageType == 'image' &&
                            attachmentInfo?.kind == ChatAttachmentKind.image;
                        final isAttachment =
                            mediaPath != null &&
                            attachmentInfo != null &&
                            messageType == attachmentInfo.messageType &&
                            attachmentInfo.kind != ChatAttachmentKind.image;
                        final hasMedia = isImage || isAttachment;
                        final body = deleted
                            ? 'Message deleted'
                            : (message['body'] as String? ?? 'Media message');

                        final deliveryLabel = mine
                            ? ChatReceiptSummary.fromRows(
                                receiptsByMessage[messageId] ??
                                    const <Map<String, dynamic>>[],
                                senderId: currentUserId,
                              ).label
                            : null;
                        final mediaStatus = messageId == null
                            ? null
                            : _mediaStatusById[messageId];
                        final validationLabel = hasMedia && mediaStatus != null
                            ? mediaStatus.pendingLabel
                            : null;

                        final Widget content;
                        if (isImage) {
                          content = _ChatImage(path: mediaPath);
                        } else if (isAttachment) {
                          content = _ChatAttachment(
                            path: mediaPath,
                            info: attachmentInfo,
                            displayName: chatAttachmentDisplayName(mediaPath),
                          );
                        } else {
                          content = Text(
                            body,
                            style: TextStyle(
                              color: mine ? Colors.white : NiptoColors.ink,
                              fontStyle: deleted
                                  ? FontStyle.italic
                                  : FontStyle.normal,
                            ),
                          );
                        }

                        return GestureDetector(
                          onLongPress: mine && !deleted
                              ? () => _showMessageActions(message)
                              : null,
                          child: Align(
                            alignment: mine
                                ? Alignment.centerRight
                                : Alignment.centerLeft,
                            child: Container(
                              constraints: BoxConstraints(
                                maxWidth:
                                    MediaQuery.sizeOf(context).width * 0.78,
                              ),
                              margin: const EdgeInsets.only(bottom: 9),
                              padding: hasMedia
                                  ? const EdgeInsets.all(5)
                                  : const EdgeInsets.symmetric(
                                      horizontal: 15,
                                      vertical: 11,
                                    ),
                              decoration: BoxDecoration(
                                color: mine ? NiptoColors.violet : Colors.white,
                                borderRadius: BorderRadius.only(
                                  topLeft: const Radius.circular(18),
                                  topRight: const Radius.circular(18),
                                  bottomLeft: Radius.circular(mine ? 18 : 5),
                                  bottomRight: Radius.circular(mine ? 5 : 18),
                                ),
                                border: mine
                                    ? null
                                    : Border.all(color: NiptoColors.border),
                              ),
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  content,
                                  if (validationLabel != null ||
                                      deliveryLabel != null)
                                    Padding(
                                      padding: EdgeInsets.only(
                                        top: hasMedia ? 5 : 4,
                                        left: hasMedia ? 6 : 0,
                                        right: hasMedia ? 6 : 0,
                                      ),
                                      child: Row(
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          if (validationLabel != null)
                                            Text(
                                              validationLabel,
                                              style: const TextStyle(
                                                fontSize: 10,
                                                color: Colors.white70,
                                              ),
                                            ),
                                          if (validationLabel != null &&
                                              deliveryLabel != null)
                                            const SizedBox(width: 6),
                                          if (deliveryLabel != null)
                                            Text(
                                              deliveryLabel,
                                              style: const TextStyle(
                                                fontSize: 10,
                                                color: Colors.white70,
                                              ),
                                            ),
                                        ],
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          ),
                        );
                      },
                    );
                  },
                );
              },
            ),
          ),
          SafeArea(
            top: false,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 8, 12, 10),
              child: Row(
                children: [
                  for (final attachmentButton in _attachmentButtons) ...[
                    SizedBox(
                      width: 38,
                      child: IconButton(
                        tooltip: attachmentButton.tooltip,
                        onPressed: _sending
                            ? null
                            : () => _onAttachmentButton(attachmentButton.kind),
                        icon: Icon(
                          attachmentButton.icon,
                          color: NiptoColors.violet,
                          size: 21,
                        ),
                        padding: EdgeInsets.zero,
                        constraints: const BoxConstraints.tightFor(
                          width: 38,
                          height: 48,
                        ),
                      ),
                    ),
                  ],
                  const SizedBox(width: 4),
                  Expanded(
                    child: TextField(
                      controller: _controller,
                      minLines: 1,
                      maxLines: 5,
                      maxLength: 10000,
                      textCapitalization: TextCapitalization.sentences,
                      onSubmitted: (_) => _send(),
                      decoration: const InputDecoration(
                        hintText: 'Write a message…',
                        contentPadding: EdgeInsets.symmetric(
                          horizontal: 16,
                          vertical: 12,
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Material(
                    color: NiptoColors.violet,
                    borderRadius: BorderRadius.circular(16),
                    child: IconButton(
                      tooltip: 'Send message',
                      onPressed: _sending ? null : _send,
                      icon: _sending
                          ? const SizedBox(
                              width: 18,
                              height: 18,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: Colors.white,
                              ),
                            )
                          : const Icon(
                              Icons.arrow_upward_rounded,
                              color: Colors.white,
                            ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _ChatImage extends StatefulWidget {
  const _ChatImage({required this.path});

  final String path;

  @override
  State<_ChatImage> createState() => _ChatImageState();
}

class _ChatImageState extends State<_ChatImage> {
  late Future<String> _signedUrl;

  @override
  void initState() {
    super.initState();
    _signedUrl = _load();
  }

  Future<String> _load() {
    return Supabase.instance.client.storage
        .from('chat-media')
        .createSignedUrl(widget.path, 1800);
  }

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<String>(
      future: _signedUrl,
      builder: (context, snapshot) {
        if (snapshot.hasError) {
          return SizedBox(
            width: 180,
            height: 120,
            child: Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(
                    Icons.broken_image_outlined,
                    color: NiptoColors.muted,
                  ),
                  TextButton.icon(
                    onPressed: () => setState(() => _signedUrl = _load()),
                    icon: const Icon(Icons.refresh, size: 16),
                    label: const Text('Retry photo'),
                  ),
                ],
              ),
            ),
          );
        }
        if (!snapshot.hasData) {
          return const SizedBox(
            width: 180,
            height: 120,
            child: Center(child: CircularProgressIndicator(strokeWidth: 2)),
          );
        }
        return ClipRRect(
          borderRadius: BorderRadius.circular(14),
          child: Image.network(
            snapshot.data!,
            width: 230,
            height: 220,
            fit: BoxFit.cover,
            errorBuilder: (_, __, ___) => SizedBox(
              width: 180,
              height: 120,
              child: Center(
                child: IconButton(
                  tooltip: 'Retry photo',
                  onPressed: () => setState(() => _signedUrl = _load()),
                  icon: const Icon(Icons.refresh, color: NiptoColors.muted),
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}

class _ChatAttachment extends StatefulWidget {
  const _ChatAttachment({
    required this.path,
    required this.info,
    required this.displayName,
  });

  final String path;
  final ChatAttachmentInfo info;
  final String displayName;

  @override
  State<_ChatAttachment> createState() => _ChatAttachmentState();
}

class _ChatAttachmentState extends State<_ChatAttachment> {
  late Future<String> _signedUrl;
  VideoPlayerController? _controller;
  String? _controllerUrl;
  bool _controllerFailed = false;
  int _generation = 0;

  bool get _needsPlayer =>
      widget.info.kind == ChatAttachmentKind.video ||
      widget.info.kind == ChatAttachmentKind.audio;

  @override
  void initState() {
    super.initState();
    _loadSignedUrl();
  }

  @override
  void didUpdateWidget(covariant _ChatAttachment oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.path != widget.path || oldWidget.info != widget.info) {
      _disposeController();
      _loadSignedUrl();
    }
  }

  @override
  void dispose() {
    _disposeController();
    super.dispose();
  }

  void _loadSignedUrl() {
    _signedUrl = Supabase.instance.client.storage
        .from('chat-media')
        .createSignedUrl(widget.path, 1800);
    if (!_needsPlayer) return;
    _signedUrl
        .then((url) {
          if (mounted) _ensureController(url);
        })
        .catchError((Object _) {});
  }

  void _disposeController() {
    _generation += 1;
    final controller = _controller;
    _controller = null;
    _controllerUrl = null;
    _controllerFailed = false;
    if (controller != null) unawaited(controller.dispose());
  }

  Future<void> _ensureController(String url) async {
    if (_controllerUrl == url && _controller != null) return;
    final generation = ++_generation;
    final previous = _controller;
    _controller = null;
    _controllerUrl = url;
    _controllerFailed = false;
    if (previous != null) await previous.dispose();
    if (!mounted || generation != _generation) return;

    final controller = VideoPlayerController.networkUrl(Uri.parse(url));
    _controller = controller;
    try {
      await controller.initialize();
      if (!mounted || generation != _generation) return;
      setState(() {});
    } catch (_) {
      if (!mounted || generation != _generation) return;
      setState(() => _controllerFailed = true);
    }
  }

  void _retryWithFreshUrl() {
    if (!mounted) return;
    setState(() {
      _disposeController();
      _loadSignedUrl();
    });
  }

  void _togglePlayback(VideoPlayerController controller) {
    if (controller.value.isPlaying) {
      controller.pause();
    } else {
      controller.play();
    }
    if (mounted) setState(() {});
  }

  Future<void> _openExternally(String url) async {
    try {
      final opened = await launchUrl(
        Uri.parse(url),
        mode: LaunchMode.externalApplication,
      );
      if (!opened && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('No app is available to open this file.'),
          ),
        );
      }
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('The file could not be opened.')),
      );
    }
  }

  IconData get _fileIcon => switch (widget.info.extension) {
    'pdf' => Icons.picture_as_pdf_outlined,
    'txt' => Icons.description_outlined,
    _ => Icons.insert_drive_file_outlined,
  };

  @override
  Widget build(BuildContext context) {
    return FutureBuilder<String>(
      future: _signedUrl,
      builder: (context, snapshot) {
        if (snapshot.hasError) {
          return _errorCard('File could not be loaded.');
        }
        if (!snapshot.hasData) {
          return const SizedBox(
            width: 230,
            height: 120,
            child: Center(child: CircularProgressIndicator(strokeWidth: 2)),
          );
        }
        final url = snapshot.data!;
        return switch (widget.info.kind) {
          ChatAttachmentKind.video => _videoContent(),
          ChatAttachmentKind.audio => _audioContent(),
          ChatAttachmentKind.file => _fileContent(url),
          ChatAttachmentKind.image => const SizedBox.shrink(),
        };
      },
    );
  }

  Widget _videoContent() {
    final controller = _controller;
    if (_controllerFailed) return _errorCard('Video could not be played.');
    if (controller == null || !controller.value.isInitialized) {
      return const SizedBox(
        width: 230,
        height: 140,
        child: Center(child: CircularProgressIndicator(strokeWidth: 2)),
      );
    }
    return SizedBox(
      width: 230,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          ClipRRect(
            borderRadius: BorderRadius.circular(12),
            child: AspectRatio(
              aspectRatio: controller.value.aspectRatio,
              child: VideoPlayer(controller),
            ),
          ),
          Row(
            children: [
              IconButton(
                tooltip: controller.value.isPlaying ? 'Pause' : 'Play',
                onPressed: () => _togglePlayback(controller),
                icon: Icon(
                  controller.value.isPlaying
                      ? Icons.pause_circle_filled
                      : Icons.play_circle_fill,
                  color: Colors.white,
                ),
              ),
              Expanded(
                child: VideoProgressIndicator(
                  controller,
                  allowScrubbing: true,
                  colors: const VideoProgressColors(
                    playedColor: Colors.white,
                    bufferedColor: Colors.white54,
                    backgroundColor: Colors.white24,
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _audioContent() {
    final controller = _controller;
    if (_controllerFailed) return _errorCard('Audio could not be played.');
    if (controller == null || !controller.value.isInitialized) {
      return const SizedBox(
        width: 230,
        height: 80,
        child: Center(child: CircularProgressIndicator(strokeWidth: 2)),
      );
    }
    return SizedBox(
      width: 230,
      child: Row(
        children: [
          const Icon(Icons.audiotrack_outlined, color: Colors.white),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  widget.displayName,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    color: Colors.white,
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                VideoProgressIndicator(
                  controller,
                  allowScrubbing: true,
                  colors: const VideoProgressColors(
                    playedColor: Colors.white,
                    bufferedColor: Colors.white54,
                    backgroundColor: Colors.white24,
                  ),
                ),
              ],
            ),
          ),
          IconButton(
            tooltip: controller.value.isPlaying ? 'Pause' : 'Play',
            onPressed: () => _togglePlayback(controller),
            icon: Icon(
              controller.value.isPlaying
                  ? Icons.pause_circle_filled
                  : Icons.play_circle_fill,
              color: Colors.white,
            ),
          ),
        ],
      ),
    );
  }

  Widget _fileContent(String url) {
    return SizedBox(
      width: 230,
      child: Row(
        children: [
          Icon(_fileIcon, color: Colors.white),
          const SizedBox(width: 9),
          Expanded(
            child: Text(
              widget.displayName,
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(color: Colors.white, fontSize: 12),
            ),
          ),
          IconButton(
            tooltip: 'Open file',
            onPressed: () => _openExternally(url),
            icon: const Icon(Icons.open_in_new, color: Colors.white),
          ),
        ],
      ),
    );
  }

  Widget _errorCard(String message) {
    return SizedBox(
      width: 230,
      height: 110,
      child: Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Icon(Icons.broken_image_outlined, color: Colors.white70),
            Text(
              message,
              style: const TextStyle(color: Colors.white70, fontSize: 11),
            ),
            TextButton.icon(
              onPressed: _retryWithFreshUrl,
              icon: const Icon(Icons.refresh, size: 16, color: Colors.white),
              label: const Text('Retry', style: TextStyle(color: Colors.white)),
            ),
          ],
        ),
      ),
    );
  }
}
