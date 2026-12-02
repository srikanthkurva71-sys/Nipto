import 'dart:async';

import 'package:flutter/material.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../services/nipto_session_manager.dart';

import '../theme/nipto_theme.dart';
import '../widgets/nipto_chat_row_actions.dart';
import 'status_screen.dart';
import 'call_screen.dart';
import 'conversation_screen.dart';
import 'notifications_screen.dart';
import 'group_create_screen.dart';

class ChatsScreen extends StatefulWidget {
  const ChatsScreen({super.key});

  @override
  State<ChatsScreen> createState() => _ChatsScreenState();
}

class _ChatsScreenState extends State<ChatsScreen> {
  final _searchController = TextEditingController();
  List<Map<String, dynamic>> _searchResults = [];
  bool _searching = false;
  bool _loadingSearch = false;
  String? _searchError;
  Timer? _searchDebounce;
  int _searchVersion = 0;
  late Future<List<_ChatPreview>> _inbox;
  late Future<List<_MessageRequestPreview>> _messageRequests;
  final Set<String> _busyRequestIds = {};

  SupabaseClient get _client => Supabase.instance.client;

  @override
  void initState() {
    super.initState();
    _inbox = _loadInbox();
    _messageRequests = _loadMessageRequests();
  }

  @override
  void dispose() {
    _searchDebounce?.cancel();
    _searchController.dispose();
    super.dispose();
  }

  Future<List<_MessageRequestPreview>> _loadMessageRequests() async {
    final userId = NiptoSessionManager.instance.userId;
    if (userId == null) return [];

    final rows = await _client.rpc('list_my_message_requests');
    return (rows as List)
        .map(
          (row) => _MessageRequestPreview.fromRpc(
            Map<String, dynamic>.from(row),
            userId,
          ),
        )
        .where((request) => request.status == 'pending')
        .toList();
  }

  Future<List<_ChatPreview>> _loadInbox() async {
    final userId = NiptoSessionManager.instance.userId;
    if (userId == null) return [];

    final memberships = await _client
        .from('conversation_members')
        .select('conversation_id')
        .eq('user_id', userId)
        .eq('membership_state', 'accepted');

    final ids = (memberships as List)
        .map((row) => row['conversation_id'] as String)
        .toList();
    if (ids.isEmpty) return [];

    final conversations = await _client
        .from('conversations')
        .select(
          'id, conversation_type, title, direct_user_a, direct_user_b, updated_at',
        )
        .inFilter('id', ids)
        .order('updated_at', ascending: false)
        .limit(60);

    final partnerIds = <String>{};
    for (final row in conversations as List) {
      if (row['conversation_type'] == 'direct') {
        final a = row['direct_user_a'] as String?;
        final b = row['direct_user_b'] as String?;
        final partner = a == userId ? b : a;
        if (partner != null) partnerIds.add(partner);
      }
    }

    // Direct conversations are shown only when at least one side follows the
    // other. Search below remains open to discover any account.
    final connectedIds = <String>{};
    if (partnerIds.isNotEmpty) {
      final followingRows = await _client
          .from('follows')
          .select('following_id')
          .eq('follower_id', userId)
          .eq('status', 'accepted')
          .inFilter('following_id', partnerIds.toList());
      final followerRows = await _client
          .from('follows')
          .select('follower_id')
          .eq('following_id', userId)
          .eq('status', 'accepted')
          .inFilter('follower_id', partnerIds.toList());
      connectedIds.addAll(
        (followingRows as List).map((row) => row['following_id'] as String),
      );
      connectedIds.addAll(
        (followerRows as List).map((row) => row['follower_id'] as String),
      );
    }

    final visiblePartnerIds = partnerIds.intersection(connectedIds);
    final profilesById = <String, Map<String, dynamic>>{};
    if (visiblePartnerIds.isNotEmpty) {
      final profiles = await _client.rpc(
        'list_chat_connections',
        params: {'p_user_ids': visiblePartnerIds.toList()},
      );
      for (final profile in profiles as List) {
        profilesById[profile['id'] as String] = Map<String, dynamic>.from(
          profile,
        );
      }
    }

    // Only fetch previews for the conversations returned by this inbox page.
    // A fixed multiplier can miss the newest message in quieter chats; paging
    // the globally ordered stream avoids that while keeping the query bounded.
    final previewConversationIds = (conversations as List)
        .map((row) => row['id'] as String)
        .toSet();
    final lastByConversation = <String, Map<String, dynamic>>{};
    const messagePageSize = 100;
    var messageOffset = 0;
    while (lastByConversation.length < previewConversationIds.length) {
      final page = await _client
          .from('messages')
          .select(
            'conversation_id, body, message_type, sender_id, created_at, deleted_at, media_path',
          )
          .inFilter('conversation_id', previewConversationIds.toList())
          .order('created_at', ascending: false)
          .range(messageOffset, messageOffset + messagePageSize - 1);
      final rows = page as List;
      if (rows.isEmpty) break;
      for (final message in rows) {
        final conversationId = message['conversation_id'] as String;
        lastByConversation.putIfAbsent(
          conversationId,
          () => Map<String, dynamic>.from(message),
        );
      }
      if (lastByConversation.length >= previewConversationIds.length) break;
      messageOffset += rows.length;
      if (rows.length < messagePageSize) break;
    }

    return (conversations as List)
        .where((raw) {
          if (raw['conversation_type'] != 'direct') return true;
          final a = raw['direct_user_a'] as String?;
          final b = raw['direct_user_b'] as String?;
          final partnerId = a == userId ? b : a;
          return partnerId != null && connectedIds.contains(partnerId);
        })
        .map((raw) {
          final row = Map<String, dynamic>.from(raw);
          final isDirect = row['conversation_type'] == 'direct';
          final a = row['direct_user_a'] as String?;
          final b = row['direct_user_b'] as String?;
          final partnerId = a == userId ? b : a;
          final profile = partnerId == null ? null : profilesById[partnerId];
          return _ChatPreview(
            id: row['id'] as String,
            title: isDirect
                ? (profile?['display_name'] as String? ?? 'Nipto user')
                : (row['title'] as String? ?? 'Group chat'),
            subtitle: isDirect
                ? '@' + (profile?['nipto_id'] as String? ?? 'member')
                : 'Group conversation',
            message: _messagePreview(lastByConversation[row['id']]),
            initials: _initials(
              isDirect
                  ? (profile?['display_name'] as String? ?? 'N')
                  : (row['title'] as String? ?? 'Nipto'),
            ),
            isDirect: isDirect,
            updatedAt: DateTime.tryParse(row['updated_at'] as String? ?? ''),
          );
        })
        .toList();
  }

  String _messagePreview(Map<String, dynamic>? message) {
    if (message == null) return 'Start a conversation';
    if (message['deleted_at'] != null) return 'Message deleted';
    switch (message['message_type']) {
      case 'image':
        return '📷 Photo';
      case 'video':
        return '🎬 Video';
      case 'audio':
        return '🎤 Voice message';
      case 'file':
        return '📎 Attachment';
      default:
        return message['body'] as String? ?? 'New message';
    }
  }

  Future<void> _handleSafetyAction(
    Map<String, dynamic> profile,
    String action,
  ) async {
    final targetId = profile['id'] as String;
    final handle = profile['nipto_id'] as String? ?? 'this account';
    final myId = NiptoSessionManager.instance.userId;
    if (myId == null) return;

    if (action == 'block') {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          title: const Text('Block this account?'),
          content: Text(
            '@' +
                handle +
                ' will not be able to find your profile or contact you. Your shared conversation will be hidden.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialogContext, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(dialogContext, true),
              child: const Text('Block'),
            ),
          ],
        ),
      );
      if (confirmed != true) return;
      try {
        await _client.from('blocked_users').insert({
          'blocker_id': myId,
          'blocked_id': targetId,
        });
        await _client
            .from('follows')
            .delete()
            .eq('follower_id', myId)
            .eq('following_id', targetId);
        await _client
            .from('follows')
            .delete()
            .eq('follower_id', targetId)
            .eq('following_id', myId);
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('@' + handle + ' has been blocked.')),
        );
        await _search(_searchController.text);
      } catch (_) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('This account could not be blocked.')),
        );
      }
      return;
    }

    final reason = await showDialog<String>(
      context: context,
      builder: (dialogContext) => SimpleDialog(
        title: const Text('Why are you reporting this account?'),
        children: [
          for (final option in const [
            ('spam', 'Spam or fake account'),
            ('harassment', 'Harassment or bullying'),
            ('hate', 'Hateful content'),
            ('impersonation', 'Impersonation'),
            ('unsafe_content', 'Unsafe content'),
            ('other', 'Something else'),
          ])
            SimpleDialogOption(
              onPressed: () => Navigator.pop(dialogContext, option.$1),
              child: Text(option.$2),
            ),
        ],
      ),
    );
    if (reason == null) return;
    try {
      await _client.from('user_reports').insert({
        'reporter_id': myId,
        'reported_user_id': targetId,
        'reason': reason,
        'content_type': 'profile',
        'details': 'Report submitted from Nipto user discovery.',
      });
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Thank you. Your report has been submitted.'),
        ),
      );
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Your report could not be submitted.')),
      );
    }
  }

  void _scheduleSearch(String value) {
    _searchDebounce?.cancel();
    _searchDebounce = Timer(
      const Duration(milliseconds: 300),
      () => _search(value),
    );
  }

  Future<void> _search(String value) async {
    final version = ++_searchVersion;
    final query = value.trim().replaceFirst('@', '').toLowerCase();
    if (query.length < 2) {
      setState(() {
        _searchResults = [];
        _searchError = null;
        _loadingSearch = false;
      });
      return;
    }

    setState(() {
      _loadingSearch = true;
      _searchError = null;
    });
    try {
      final result = await _client.rpc(
        'search_profiles',
        params: {'p_query': query, 'p_limit': 20},
      );
      if (!mounted || version != _searchVersion) return;
      final profiles = (result as List)
          .map((row) => Map<String, dynamic>.from(row))
          .toList();
      final myId = NiptoSessionManager.instance.userId;
      if (profiles.isNotEmpty && myId != null) {
        final ids = profiles.map((profile) => profile['id'] as String).toList();
        final existing = await _client
            .from('follows')
            .select('following_id, status')
            .eq('follower_id', myId)
            .inFilter('following_id', ids);
        final states = <String, String>{};
        for (final row in existing as List) {
          states[row['following_id'] as String] = row['status'] as String;
        }
        final inbound = await _client
            .from('follows')
            .select('follower_id, status')
            .eq('following_id', myId)
            .inFilter('follower_id', ids);
        final inboundStates = <String, String>{};
        for (final row in inbound as List) {
          inboundStates[row['follower_id'] as String] = row['status'] as String;
        }
        final outgoingRequests = await _client
            .from('message_requests')
            .select('id, recipient_id, status')
            .eq('sender_id', myId)
            .eq('status', 'pending')
            .inFilter('recipient_id', ids);
        final incomingRequests = await _client
            .from('message_requests')
            .select('id, sender_id, status')
            .eq('recipient_id', myId)
            .eq('status', 'pending')
            .inFilter('sender_id', ids);
        final outgoingByRecipient = <String, String>{};
        for (final row in outgoingRequests as List) {
          outgoingByRecipient[row['recipient_id'] as String] =
              row['id'] as String;
        }
        final incomingBySender = <String, String>{};
        for (final row in incomingRequests as List) {
          incomingBySender[row['sender_id'] as String] = row['id'] as String;
        }
        for (final profile in profiles) {
          final profileId = profile['id'] as String;
          profile['my_follow_state'] = states[profileId];
          profile['their_follow_state'] = inboundStates[profileId];
          profile['chat_connected'] =
              states[profileId] == 'accepted' ||
              inboundStates[profileId] == 'accepted';
          profile['outgoing_message_request_id'] =
              outgoingByRecipient[profileId];
          profile['incoming_message_request_id'] = incomingBySender[profileId];
        }
      }
      if (!mounted || version != _searchVersion) return;
      setState(() => _searchResults = profiles);
    } catch (_) {
      if (!mounted || version != _searchVersion) return;
      setState(() => _searchError = 'Search is unavailable. Please try again.');
    } finally {
      if (mounted && version == _searchVersion)
        setState(() => _loadingSearch = false);
    }
  }

  Future<void> _follow(Map<String, dynamic> profile) async {
    final userId = NiptoSessionManager.instance.userId;
    if (userId == null) return;
    final targetId = profile['id'] as String;
    final handle = profile['nipto_id'] as String? ?? 'this account';
    final state = profile['my_follow_state'] as String?;
    try {
      if (state == 'accepted' || state == 'pending') {
        await _client.from('follows').delete().match({
          'follower_id': userId,
          'following_id': targetId,
        });
      } else {
        await _client.from('follows').insert({
          'follower_id': userId,
          'following_id': targetId,
        });
      }
      if (!mounted) return;
      final message = state == 'accepted'
          ? 'Unfollowed @$handle.'
          : state == 'pending'
          ? 'Follow request cancelled.'
          : profile['is_private'] == true
          ? 'Follow request sent.'
          : 'You are now following @$handle.';
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(message)));
      await _search(_searchController.text);
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Could not update this follow.')),
      );
    }
  }

  Future<void> _startChatCall(_ChatPreview chat) async {
    try {
      final result = await _client.rpc(
        'start_nipto_call',
        params: {'p_conversation_id': chat.id, 'p_media_type': 'audio'},
      );
      final rows = List<Map<String, dynamic>>.from(result as List);
      if (rows.isEmpty) throw StateError('Call could not be started.');
      if (!mounted) return;
      await Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => CallScreen(
            callId: rows.first['call_id'] as String,
            mediaType: 'audio',
            isCaller: true,
            peerTitle: chat.title,
          ),
        ),
      );
    } catch (error) {
      if (!mounted) return;
      final text = error.toString().toLowerCase();
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            text.contains('already active')
                ? 'A call is already active in this conversation.'
                : text.contains('permission')
                ? 'Call permission is unavailable.'
                : 'Could not start this call. Try again from the conversation.',
          ),
        ),
      );
    }
  }

  Future<void> _startChat(Map<String, dynamic> profile) async {
    if (profile['chat_connected'] != true) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Follow or be followed by this account to start a chat.',
          ),
        ),
      );
      return;
    }
    try {
      final conversationId = await _client.rpc(
        'create_or_get_direct_conversation',
        params: {'p_other_user': profile['id']},
      );
      if (!mounted) return;
      await Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => ConversationScreen(
            conversationId: conversationId as String,
            title: profile['display_name'] as String? ?? 'Nipto user',
            subtitle: '@' + (profile['nipto_id'] as String? ?? ''),
          ),
        ),
      );
      if (mounted) setState(() => _inbox = _loadInbox());
    } catch (_) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('This conversation cannot be started.')),
      );
    }
  }

  Future<void> _sendMessageRequest(Map<String, dynamic> profile) async {
    final targetId = profile['id'] as String?;
    if (targetId == null) return;
    try {
      await _client.rpc(
        'send_message_request',
        params: {'p_recipient_id': targetId},
      );
      if (!mounted) return;
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(const SnackBar(content: Text('Message request sent.')));
      await _search(_searchController.text);
      setState(() => _messageRequests = _loadMessageRequests());
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(_messageRequestError(error))));
    }
  }

  Future<void> _respondToMessageRequest(
    _MessageRequestPreview request, {
    required bool accept,
  }) async {
    if (_busyRequestIds.contains(request.id)) return;
    setState(() => _busyRequestIds.add(request.id));
    try {
      if (accept) {
        final conversationId = await _client.rpc(
          'accept_message_request',
          params: {'p_request_id': request.id},
        );
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Message request accepted.')),
        );
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => ConversationScreen(
              conversationId: conversationId as String,
              title: request.displayName,
              subtitle: '@' + request.handle,
            ),
          ),
        );
      } else {
        await _client.rpc(
          'decline_message_request',
          params: {'p_request_id': request.id},
        );
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Message request declined.')),
        );
      }
      if (mounted) {
        setState(() {
          _inbox = _loadInbox();
          _messageRequests = _loadMessageRequests();
        });
      }
    } catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(_messageRequestError(error))));
    } finally {
      if (mounted) setState(() => _busyRequestIds.remove(request.id));
    }
  }

  String _messageRequestError(Object error) {
    final text = error.toString().toLowerCase();
    if (text.contains('already sent you a message request')) {
      return 'This person already sent you a message request.';
    }
    if (text.contains('direct conversation already exists')) {
      return 'A conversation already exists with this account.';
    }
    if (text.contains('no longer pending')) {
      return 'This message request is no longer pending.';
    }
    if (text.contains('unavailable')) {
      return 'This conversation is unavailable.';
    }
    return 'The message request could not be updated.';
  }

  String _timeLabel(DateTime? value) {
    if (value == null) return '';
    final now = DateTime.now();
    if (now.difference(value).inDays == 0) {
      final hour = value.hour % 12 == 0 ? 12 : value.hour % 12;
      final minute = value.minute.toString().padLeft(2, '0');
      return hour.toString() + ':' + minute;
    }
    if (now.difference(value).inDays < 7) {
      const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
      return days[value.weekday - 1];
    }
    return value.day.toString() + '/' + value.month.toString();
  }

  @override
  Widget build(BuildContext context) {
    return SafeArea(
      child: RefreshIndicator(
        onRefresh: () async {
          final refreshed = _loadInbox();
          setState(() => _inbox = refreshed);
          await refreshed;
        },
        child: CustomScrollView(
          physics: const AlwaysScrollableScrollPhysics(),
          slivers: [
            SliverPadding(
              padding: const EdgeInsets.fromLTRB(20, 17, 20, 8),
              sliver: SliverToBoxAdapter(
                child: Row(
                  children: [
                    const Text(
                      'nipto',
                      style: TextStyle(
                        fontSize: 29,
                        fontWeight: FontWeight.w900,
                        letterSpacing: -1.5,
                        color: NiptoColors.ink,
                      ),
                    ),
                    const Spacer(),
                    IconButton(
                      tooltip: 'Notifications',
                      onPressed: () => Navigator.of(context).push(
                        MaterialPageRoute<void>(
                          builder: (_) => const NotificationsScreen(),
                        ),
                      ),
                      icon: const Icon(Icons.notifications_none_rounded),
                    ),
                    IconButton(
                      tooltip: 'New group',
                      onPressed: () => Navigator.of(context)
                          .push(
                            MaterialPageRoute<void>(
                              builder: (_) => const GroupCreateScreen(),
                            ),
                          )
                          .then((_) {
                            if (mounted) setState(() => _inbox = _loadInbox());
                          }),
                      icon: const Icon(Icons.group_add_outlined),
                    ),
                    IconButton(
                      tooltip: 'New chat',
                      onPressed: () => setState(() => _searching = true),
                      icon: const Icon(Icons.edit_square),
                    ),
                  ],
                ),
              ),
            ),
            SliverPadding(
              padding: const EdgeInsets.fromLTRB(20, 0, 20, 14),
              sliver: SliverToBoxAdapter(
                child: TextField(
                  controller: _searchController,
                  onTap: () => setState(() => _searching = true),
                  onChanged: _scheduleSearch,
                  decoration: InputDecoration(
                    hintText: 'Search people by ID or name',
                    prefixIcon: const Icon(Icons.search_rounded),
                    suffixIcon: _searching
                        ? IconButton(
                            tooltip: 'Clear search',
                            onPressed: () {
                              _searchDebounce?.cancel();
                              _searchVersion++;
                              _searchController.clear();
                              setState(() {
                                _searching = false;
                                _searchResults = [];
                              });
                            },
                            icon: const Icon(Icons.close_rounded),
                          )
                        : null,
                  ),
                ),
              ),
            ),
            if (_searching)
              SliverPadding(
                padding: const EdgeInsets.symmetric(horizontal: 20),
                sliver: SliverToBoxAdapter(child: _buildSearchResults()),
              )
            else ...[
              SliverToBoxAdapter(child: _buildStatusTray()),
              SliverPadding(
                padding: const EdgeInsets.fromLTRB(20, 18, 20, 7),
                sliver: SliverToBoxAdapter(
                  child: Text(
                    'Message requests',
                    style: Theme.of(context).textTheme.titleLarge,
                  ),
                ),
              ),
              SliverPadding(
                padding: const EdgeInsets.symmetric(horizontal: 20),
                sliver: SliverToBoxAdapter(child: _buildMessageRequests()),
              ),
              SliverPadding(
                padding: const EdgeInsets.fromLTRB(20, 18, 20, 7),
                sliver: SliverToBoxAdapter(
                  child: Row(
                    children: [
                      Text(
                        'Messages',
                        style: Theme.of(context).textTheme.titleLarge,
                      ),
                      const Spacer(),
                      TextButton(
                        onPressed: () => setState(() => _searching = true),
                        child: const Text('Find people'),
                      ),
                    ],
                  ),
                ),
              ),
              SliverPadding(
                padding: const EdgeInsets.symmetric(horizontal: 20),
                sliver: FutureBuilder<List<_ChatPreview>>(
                  future: _inbox,
                  builder: (context, snapshot) {
                    if (snapshot.connectionState == ConnectionState.waiting) {
                      return const SliverToBoxAdapter(
                        child: Padding(
                          padding: EdgeInsets.all(36),
                          child: Center(child: CircularProgressIndicator()),
                        ),
                      );
                    }
                    if (snapshot.hasError) {
                      return SliverToBoxAdapter(
                        child: _EmptyPanel(
                          title: 'Could not load chats',
                          subtitle:
                              'Check your connection and pull down to retry.',
                          icon: Icons.cloud_off_rounded,
                        ),
                      );
                    }
                    final chats = snapshot.data ?? [];
                    if (chats.isEmpty) {
                      return const SliverToBoxAdapter(
                        child: _EmptyPanel(
                          title: 'Your conversations start here',
                          subtitle:
                              'Search for any account. Chats are available when either side follows the other.',
                          icon: Icons.forum_outlined,
                        ),
                      );
                    }
                    return SliverList.separated(
                      itemCount: chats.length,
                      separatorBuilder: (_, __) =>
                          const Divider(height: 1, indent: 72),
                      itemBuilder: (context, index) {
                        final chat = chats[index];
                        return ListTile(
                          contentPadding: const EdgeInsets.symmetric(
                            vertical: 7,
                            horizontal: 2,
                          ),
                          leading: CircleAvatar(
                            radius: 25,
                            backgroundColor: NiptoColors.violetSoft,
                            child: Text(
                              chat.initials,
                              style: const TextStyle(
                                color: NiptoColors.violet,
                                fontWeight: FontWeight.w800,
                              ),
                            ),
                          ),
                          title: Text(
                            chat.title,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          subtitle: Text(
                            chat.message.isEmpty ? chat.subtitle : chat.message,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          trailing: NiptoChatRowActions(
                            isDirect: chat.isDirect,
                            callTooltip: 'Call ${chat.title}',
                            timeLabel: _timeLabel(chat.updatedAt),
                            onCall: () => _startChatCall(chat),
                          ),
                          onTap: () async {
                            await Navigator.of(context).push(
                              MaterialPageRoute<void>(
                                builder: (_) => ConversationScreen(
                                  conversationId: chat.id,
                                  title: chat.title,
                                  subtitle: chat.subtitle,
                                  enableCalls: chat.isDirect,
                                ),
                              ),
                            );
                            if (mounted) setState(() => _inbox = _loadInbox());
                          },
                        );
                      },
                    );
                  },
                ),
              ),
            ],
            const SliverToBoxAdapter(child: SizedBox(height: 22)),
          ],
        ),
      ),
    );
  }

  Widget _buildStatusTray() => const StatusTray();

  Widget _buildMessageRequests() {
    return FutureBuilder<List<_MessageRequestPreview>>(
      future: _messageRequests,
      builder: (context, snapshot) {
        if (snapshot.connectionState == ConnectionState.waiting) {
          return const Padding(
            padding: EdgeInsets.symmetric(vertical: 12),
            child: Center(child: CircularProgressIndicator()),
          );
        }
        if (snapshot.hasError) {
          return const Padding(
            padding: EdgeInsets.symmetric(vertical: 8),
            child: Text(
              'Message requests could not be loaded.',
              style: TextStyle(color: NiptoColors.muted),
            ),
          );
        }
        final requests = snapshot.data ?? [];
        final incoming = requests.where((r) => r.isIncoming).toList();
        if (incoming.isEmpty) {
          return const Padding(
            padding: EdgeInsets.symmetric(vertical: 8),
            child: Text(
              'No pending message requests.',
              style: TextStyle(color: NiptoColors.muted),
            ),
          );
        }
        return Column(
          children: incoming.map((request) {
            final busy = _busyRequestIds.contains(request.id);
            return Padding(
              padding: const EdgeInsets.symmetric(vertical: 6),
              child: Row(
                children: [
                  CircleAvatar(
                    backgroundColor: NiptoColors.violetSoft,
                    child: Text(
                      _initials(request.displayName),
                      style: const TextStyle(color: NiptoColors.violet),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          request.displayName,
                          style: const TextStyle(fontWeight: FontWeight.w700),
                        ),
                        Text(
                          '@${request.handle} wants to message you',
                          style: const TextStyle(
                            color: NiptoColors.muted,
                            fontSize: 12,
                          ),
                        ),
                      ],
                    ),
                  ),
                  TextButton(
                    onPressed: busy
                        ? null
                        : () =>
                              _respondToMessageRequest(request, accept: false),
                    child: const Text('Decline'),
                  ),
                  const SizedBox(width: 4),
                  FilledButton(
                    onPressed: busy
                        ? null
                        : () => _respondToMessageRequest(request, accept: true),
                    child: const Text('Accept'),
                  ),
                ],
              ),
            );
          }).toList(),
        );
      },
    );
  }

  Widget _buildSearchResults() {
    if (_loadingSearch) {
      return const Padding(
        padding: EdgeInsets.all(24),
        child: Center(child: CircularProgressIndicator()),
      );
    }
    if (_searchError != null) return Text(_searchError!);
    if (_searchController.text.trim().length < 2) {
      return const Padding(
        padding: EdgeInsets.only(top: 12),
        child: Text(
          'Enter at least 2 characters to find people.',
          style: TextStyle(color: NiptoColors.muted),
        ),
      );
    }
    if (_searchResults.isEmpty) {
      return const Padding(
        padding: EdgeInsets.only(top: 24),
        child: _EmptyPanel(
          title: 'No people found',
          subtitle: 'Check the spelling or try another ID or name.',
          icon: Icons.person_search_rounded,
        ),
      );
    }
    return Column(
      children: _searchResults.map((profile) {
        final name = profile['display_name'] as String? ?? 'Nipto user';
        final handle = profile['nipto_id'] as String? ?? '';
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: Row(
            children: [
              CircleAvatar(
                backgroundColor: NiptoColors.violetSoft,
                child: Text(
                  _initials(name),
                  style: const TextStyle(color: NiptoColors.violet),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      name,
                      style: const TextStyle(fontWeight: FontWeight.w700),
                    ),
                    Text(
                      '@' +
                          handle +
                          (profile['my_follow_state'] == 'accepted' &&
                                  profile['their_follow_state'] == 'accepted'
                              ? ' · Mutual'
                              : profile['their_follow_state'] == 'accepted'
                              ? ' · Follows you'
                              : profile['my_follow_state'] == 'accepted'
                              ? ' · Following'
                              : ''),
                      style: const TextStyle(
                        color: NiptoColors.muted,
                        fontSize: 12,
                      ),
                    ),
                  ],
                ),
              ),
              if (profile['chat_connected'] == true)
                IconButton(
                  tooltip: 'Message',
                  onPressed: () => _startChat(profile),
                  icon: const Icon(
                    Icons.chat_bubble_outline_rounded,
                    color: NiptoColors.violet,
                  ),
                )
              else if (profile['incoming_message_request_id'] is String)
                TextButton(
                  onPressed: () {
                    final id = profile['incoming_message_request_id'] as String;
                    final request = _MessageRequestPreview(
                      id: id,
                      senderId: profile['id'] as String,
                      recipientId: NiptoSessionManager.instance.userId ?? '',
                      status: 'pending',
                      conversationId: null,
                      createdAt: null,
                      respondedAt: null,
                      senderNiptoId: profile['nipto_id'] as String? ?? '',
                      senderDisplayName:
                          profile['display_name'] as String? ?? 'Nipto user',
                      senderAvatarPath: profile['avatar_path'] as String?,
                      senderIsPrivate: profile['is_private'] == true,
                      recipientNiptoId: '',
                      recipientDisplayName: '',
                      isIncoming: true,
                    );
                    _respondToMessageRequest(request, accept: true);
                  },
                  child: const Text('Accept'),
                )
              else if (profile['outgoing_message_request_id'] is String)
                const Padding(
                  padding: EdgeInsets.symmetric(horizontal: 8),
                  child: Text(
                    'Requested',
                    style: TextStyle(color: NiptoColors.muted, fontSize: 12),
                  ),
                )
              else
                IconButton(
                  tooltip: 'Request to message',
                  onPressed: () => _sendMessageRequest(profile),
                  icon: const Icon(
                    Icons.mail_outline_rounded,
                    color: NiptoColors.violet,
                  ),
                ),
              OutlinedButton(
                onPressed: () => _follow(profile),
                child: Text(
                  profile['my_follow_state'] == 'accepted' &&
                          profile['their_follow_state'] == 'accepted'
                      ? 'Mutual'
                      : profile['my_follow_state'] == 'accepted'
                      ? 'Following'
                      : profile['my_follow_state'] == 'pending'
                      ? 'Requested'
                      : profile['their_follow_state'] == 'accepted'
                      ? 'Follow back'
                      : profile['is_private'] == true
                      ? 'Request'
                      : 'Follow',
                ),
              ),
              PopupMenuButton<String>(
                tooltip: 'Safety options',
                onSelected: (action) => _handleSafetyAction(profile, action),
                itemBuilder: (context) => const [
                  PopupMenuItem(value: 'block', child: Text('Block account')),
                  PopupMenuItem(value: 'report', child: Text('Report account')),
                ],
              ),
            ],
          ),
        );
      }).toList(),
    );
  }

  String _initials(String value) {
    final parts = value.trim().split(RegExp(r'\s+'));
    if (parts.isEmpty || parts.first.isEmpty) return 'N';
    if (parts.length == 1) return parts.first.substring(0, 1).toUpperCase();
    return (parts.first.substring(0, 1) + parts.last.substring(0, 1))
        .toUpperCase();
  }
}

class _ChatPreview {
  const _ChatPreview({
    required this.id,
    required this.title,
    required this.subtitle,
    required this.message,
    required this.initials,
    required this.isDirect,
    required this.updatedAt,
  });

  final String id;
  final String title;
  final String subtitle;
  final String message;
  final String initials;
  final bool isDirect;
  final DateTime? updatedAt;
}

class _MessageRequestPreview {
  const _MessageRequestPreview({
    required this.id,
    required this.senderId,
    required this.recipientId,
    required this.status,
    required this.conversationId,
    required this.createdAt,
    required this.respondedAt,
    required this.senderNiptoId,
    required this.senderDisplayName,
    required this.senderAvatarPath,
    required this.senderIsPrivate,
    required this.recipientNiptoId,
    required this.recipientDisplayName,
    required this.isIncoming,
  });

  final String id;
  final String senderId;
  final String recipientId;
  final String status;
  final String? conversationId;
  final DateTime? createdAt;
  final DateTime? respondedAt;
  final String senderNiptoId;
  final String senderDisplayName;
  final String? senderAvatarPath;
  final bool senderIsPrivate;
  final String recipientNiptoId;
  final String recipientDisplayName;
  final bool isIncoming;

  String get displayName =>
      senderDisplayName.isEmpty ? 'Nipto user' : senderDisplayName;
  String get handle => senderNiptoId.isEmpty ? 'member' : senderNiptoId;

  factory _MessageRequestPreview.fromRpc(
    Map<String, dynamic> row,
    String userId,
  ) {
    final senderId = row['sender_id'] as String? ?? '';
    return _MessageRequestPreview(
      id: row['id'] as String? ?? '',
      senderId: senderId,
      recipientId: row['recipient_id'] as String? ?? '',
      status: row['status'] as String? ?? 'pending',
      conversationId: row['conversation_id'] as String?,
      createdAt: DateTime.tryParse(row['created_at'] as String? ?? ''),
      respondedAt: DateTime.tryParse(row['responded_at'] as String? ?? ''),
      senderNiptoId: row['sender_nipto_id'] as String? ?? '',
      senderDisplayName: row['sender_display_name'] as String? ?? 'Nipto user',
      senderAvatarPath: row['sender_avatar_path'] as String?,
      senderIsPrivate: row['sender_is_private'] == true,
      recipientNiptoId: row['recipient_nipto_id'] as String? ?? '',
      recipientDisplayName: row['recipient_display_name'] as String? ?? '',
      isIncoming: senderId != userId,
    );
  }
}

class _EmptyPanel extends StatelessWidget {
  const _EmptyPanel({
    required this.title,
    required this.subtitle,
    required this.icon,
  });

  final String title;
  final String subtitle;
  final IconData icon;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 30, horizontal: 12),
      child: Column(
        children: [
          Icon(icon, size: 34, color: NiptoColors.violet),
          const SizedBox(height: 12),
          Text(
            title,
            textAlign: TextAlign.center,
            style: const TextStyle(fontWeight: FontWeight.w800, fontSize: 16),
          ),
          const SizedBox(height: 6),
          Text(
            subtitle,
            textAlign: TextAlign.center,
            style: const TextStyle(color: NiptoColors.muted, height: 1.4),
          ),
        ],
      ),
    );
  }
}
