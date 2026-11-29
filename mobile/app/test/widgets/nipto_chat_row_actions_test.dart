import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nipto/widgets/nipto_chat_row_actions.dart';

void main() {
  testWidgets('direct chat rows expose a call action and invoke it', (
    tester,
  ) async {
    var callCount = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: NiptoChatRowActions(
            isDirect: true,
            callTooltip: 'Call Ada',
            timeLabel: '12:30',
            onCall: () => callCount++,
          ),
        ),
      ),
    );

    expect(find.byTooltip('Call Ada'), findsOneWidget);
    expect(find.text('12:30'), findsOneWidget);

    await tester.tap(find.byTooltip('Call Ada'));
    await tester.pump();

    expect(callCount, 1);
  });

  testWidgets('group chat rows hide the direct-call action', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: NiptoChatRowActions(
            isDirect: false,
            callTooltip: 'Call Ada',
            timeLabel: '09:15',
          ),
        ),
      ),
    );

    expect(find.byIcon(Icons.call_outlined), findsNothing);
    expect(find.text('09:15'), findsOneWidget);
  });
}
