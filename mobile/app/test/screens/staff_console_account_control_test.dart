import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:nipto/screens/staff_console_screen.dart';

class _Call {
  const _Call(this.function, this.params);

  final String function;
  final Map<String, dynamic>? params;
}

Widget _control(StaffAccountRpc rpc) {
  return MaterialApp(home: StaffAccountControl(rpc: rpc));
}

void main() {
  testWidgets('suspends an account by Nipto ID through the staff RPC', (
    tester,
  ) async {
    final calls = <_Call>[];
    await tester.pumpWidget(
      _control((function, {params}) async {
        calls.add(_Call(function, params));
        return [
          {
            'user_id': '11111111-1111-1111-1111-111111111111',
            'nipto_id': 'bad_actor',
            'account_state': 'suspended',
          },
        ];
      }),
    );

    await tester.enterText(
      find.byKey(const Key('staff-account-identifier')),
      'bad_actor',
    );
    await tester.tap(find.text('Suspend'));
    await tester.pumpAndSettle();

    expect(calls, hasLength(1));
    expect(calls.single.function, 'staff_set_account_state_by_identifier');
    expect(calls.single.params, {
      'p_identifier': 'bad_actor',
      'p_state': 'suspended',
    });
    expect(find.byKey(const Key('staff-account-message')), findsOneWidget);
    expect(find.text('Account is now suspended.'), findsOneWidget);
  });

  testWidgets('restores an account by user id', (tester) async {
    final calls = <_Call>[];
    await tester.pumpWidget(
      _control((function, {params}) async {
        calls.add(_Call(function, params));
        return [
          {
            'user_id': '22222222-2222-2222-2222-222222222222',
            'nipto_id': 'member',
            'account_state': 'active',
          },
        ];
      }),
    );

    await tester.enterText(
      find.byKey(const Key('staff-account-identifier')),
      '22222222-2222-2222-2222-222222222222',
    );
    await tester.tap(find.text('Restore'));
    await tester.pumpAndSettle();

    expect(calls.single.params, {
      'p_identifier': '22222222-2222-2222-2222-222222222222',
      'p_state': 'active',
    });
    expect(find.text('Account is now active.'), findsOneWidget);
  });

  testWidgets('checks the current account state', (tester) async {
    final calls = <_Call>[];
    await tester.pumpWidget(
      _control((function, {params}) async {
        calls.add(_Call(function, params));
        return [
          {
            'user_id': '33333333-3333-3333-3333-333333333333',
            'nipto_id': 'member',
            'account_state': 'deactivated',
          },
        ];
      }),
    );

    await tester.enterText(
      find.byKey(const Key('staff-account-identifier')),
      'member',
    );
    await tester.tap(find.text('Check status'));
    await tester.pumpAndSettle();

    expect(calls.single.function, 'staff_get_account_state_by_identifier');
    expect(calls.single.params, {'p_identifier': 'member'});
    expect(find.text('Current state: deactivated.'), findsOneWidget);
  });

  testWidgets('surfaces RPC errors instead of claiming success', (
    tester,
  ) async {
    await tester.pumpWidget(
      _control((function, {params}) async {
        throw Exception('Staff access required');
      }),
    );

    await tester.enterText(
      find.byKey(const Key('staff-account-identifier')),
      'member',
    );
    await tester.tap(find.text('Deactivate'));
    await tester.pumpAndSettle();

    expect(find.text('Staff access required'), findsOneWidget);
    expect(find.textContaining('Account is now'), findsNothing);
  });

  testWidgets('does not call RPCs with an empty identifier', (tester) async {
    final calls = <_Call>[];
    await tester.pumpWidget(
      _control((function, {params}) async {
        calls.add(_Call(function, params));
        return <dynamic>[];
      }),
    );

    await tester.tap(find.text('Suspend'));
    await tester.pumpAndSettle();

    expect(calls, isEmpty);
    expect(find.text('Enter a Nipto ID or user ID.'), findsOneWidget);
  });
}
