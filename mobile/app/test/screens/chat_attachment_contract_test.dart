import 'package:flutter_test/flutter_test.dart';
import 'package:nipto/screens/conversation_screen.dart';

void main() {
  const conversationId = '11111111-1111-4111-8111-111111111111';
  const ownerId = '22222222-2222-4222-8222-222222222222';
  const timestamp = 1700000000123456;

  test('allowed chat attachment names map to canonical MIME and limits', () {
    final expectations = <(String, String, ChatAttachmentKind, String, int)>[
      ('photo.jpg', 'image/jpeg', ChatAttachmentKind.image, 'image', 10485760),
      ('photo.jpeg', 'image/jpeg', ChatAttachmentKind.image, 'image', 10485760),
      ('photo.png', 'image/png', ChatAttachmentKind.image, 'image', 10485760),
      ('photo.webp', 'image/webp', ChatAttachmentKind.image, 'image', 10485760),
      ('clip.mp4', 'video/mp4', ChatAttachmentKind.video, 'video', 26214400),
      ('song.mp3', 'audio/mpeg', ChatAttachmentKind.audio, 'audio', 26214400),
      ('voice.m4a', 'audio/mp4', ChatAttachmentKind.audio, 'audio', 26214400),
      (
        'notes.pdf',
        'application/pdf',
        ChatAttachmentKind.file,
        'file',
        26214400,
      ),
      ('notes.txt', 'text/plain', ChatAttachmentKind.file, 'file', 1048576),
    ];

    for (final entry in expectations) {
      final info = chatAttachmentInfoForName(entry.$1);
      expect(info, isNotNull, reason: entry.$1);
      expect(info!.mime, entry.$2, reason: entry.$1);
      expect(info.kind, entry.$3, reason: entry.$1);
      expect(info.messageType, entry.$4, reason: entry.$1);
      expect(info.maxBytes, entry.$5, reason: entry.$1);
    }
  });

  test('chat attachment names are normalized and unknown types rejected', () {
    expect(
      chatAttachmentDisplayName(r'C:\fake\folder\report.PDF'),
      'report.PDF',
    );
    expect(
      chatAttachmentInfoForName(r'C:\fake\folder\report.PDF')?.extension,
      'pdf',
    );
    expect(chatAttachmentInfoForName('/tmp/clip.MP4')?.mime, 'video/mp4');
    expect(chatAttachmentInfoForName('archive.exe'), isNull);
    expect(chatAttachmentInfoForName('photo.jpg.exe'), isNull);
    expect(chatAttachmentInfoForName('no-extension'), isNull);
    expect(chatAttachmentDisplayName('x' * 250).length, 200);
  });

  test('chat media object paths keep the canonical owner-prefixed shape', () {
    final path = chatMediaObjectPath(
      conversationId: conversationId,
      ownerId: ownerId,
      timestampMicroseconds: timestamp,
      extension: 'mp3',
    );

    expect(path, '$conversationId/$ownerId/$timestamp.mp3');
    expect(
      RegExp(
        r'^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
      ).hasMatch(path.split('/').first),
      isTrue,
    );
    expect(
      RegExp(
        r'^[0-9]{10,20}\.(jpg|jpeg|png|webp|mp4|mp3|m4a|pdf|txt)$',
      ).hasMatch(path.split('/').last),
      isTrue,
    );
  });

  test('receipt labels come only from real recipient timestamps', () {
    const senderId = '33333333-3333-4333-8333-333333333333';
    const recipientA = '44444444-4444-4444-8444-444444444444';
    const recipientB = '55555555-5555-4555-8555-555555555555';

    final empty = ChatReceiptSummary.fromRows(const [], senderId: senderId);
    expect(empty.state, ChatDeliveryState.none);
    expect(empty.label, isNull);
    expect(empty.recipientCount, 0);

    final delivered = ChatReceiptSummary.fromRows([
      {'user_id': recipientA, 'delivered_at': '2026-01-01T00:00:00Z'},
      {'user_id': recipientB, 'delivered_at': null, 'read_at': null},
    ], senderId: senderId);
    expect(delivered.state, ChatDeliveryState.delivered);
    expect(delivered.label, 'Delivered');
    expect(delivered.recipientCount, 2);

    final read = ChatReceiptSummary.fromRows([
      {'user_id': recipientA, 'delivered_at': '2026-01-01T00:00:00Z'},
      {
        'user_id': recipientB,
        'delivered_at': '2026-01-01T00:01:00Z',
        'read_at': '2026-01-01T00:02:00Z',
      },
    ], senderId: senderId);
    expect(read.state, ChatDeliveryState.read);
    expect(read.label, 'Read');

    final senderOnly = ChatReceiptSummary.fromRows([
      {
        'user_id': senderId,
        'delivered_at': '2026-01-01T00:00:00Z',
        'read_at': '2026-01-01T00:00:00Z',
      },
      {'user_id': recipientA, 'delivered_at': null, 'read_at': null},
    ], senderId: senderId);
    expect(senderOnly.state, ChatDeliveryState.none);
    expect(senderOnly.label, isNull);
    expect(senderOnly.recipientCount, 1);
  });
}
