import 'package:flutter/material.dart';

import '../theme/nipto_theme.dart';

/// Message/call controls shown on an accepted-connection row.
class NiptoConnectionActions extends StatelessWidget {
  const NiptoConnectionActions({
    super.key,
    required this.handle,
    required this.busy,
    required this.onMessage,
    required this.onCall,
    this.onUnfollow,
  });

  final String handle;
  final bool busy;
  final VoidCallback onMessage;
  final VoidCallback onCall;
  final VoidCallback? onUnfollow;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        IconButton(
          tooltip: 'Message @$handle',
          onPressed: busy ? null : onMessage,
          icon: const Icon(
            Icons.chat_bubble_outline_rounded,
            size: 20,
            color: NiptoColors.violet,
          ),
        ),
        IconButton(
          tooltip: 'Call @$handle',
          onPressed: busy ? null : onCall,
          icon: const Icon(
            Icons.call_outlined,
            size: 20,
            color: NiptoColors.violet,
          ),
        ),
        if (onUnfollow != null)
          TextButton(
            onPressed: busy ? null : onUnfollow,
            child: const Text('Following'),
          ),
      ],
    );
  }
}
