import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:nipto/services/nipto_call_service.dart';

class _NoopMediaStream extends Fake implements MediaStream {}

class FakeNiptoCallPeer implements NiptoCallPeer {
  RTCPeerConnectionState? state =
      RTCPeerConnectionState.RTCPeerConnectionStateNew;
  void Function(RTCIceCandidate candidate)? _onIceCandidate;
  void Function(RTCTrackEvent event)? _onTrack;
  void Function(RTCPeerConnectionState state)? _onConnectionState;

  int restartIceCalls = 0;
  int createOfferCalls = 0;
  int setLocalDescriptionCalls = 0;
  int closeCalls = 0;
  final List<Map<String, dynamic>> offerConstraints = [];
  Object? createOfferError;
  Object? restartIceError;

  @override
  RTCPeerConnectionState? get connectionState => state;

  @override
  set onIceCandidate(void Function(RTCIceCandidate candidate) handler) {
    _onIceCandidate = handler;
  }

  @override
  set onTrack(void Function(RTCTrackEvent event) handler) {
    _onTrack = handler;
  }

  @override
  set onConnectionState(void Function(RTCPeerConnectionState state) handler) {
    _onConnectionState = handler;
  }

  void emitConnectionState(RTCPeerConnectionState next) {
    state = next;
    _onConnectionState?.call(next);
  }

  @override
  Future<void> addCandidate(RTCIceCandidate candidate) async {}

  @override
  Future<void> addTrack(MediaStreamTrack track, MediaStream stream) async {}

  @override
  Future<void> close() async {
    closeCalls += 1;
  }

  @override
  Future<RTCSessionDescription> createAnswer([
    Map<String, dynamic> constraints = const {},
  ]) async {
    return RTCSessionDescription('answer-sdp', 'answer');
  }

  @override
  Future<RTCSessionDescription> createOffer([
    Map<String, dynamic> constraints = const {},
  ]) async {
    createOfferCalls += 1;
    offerConstraints.add(Map<String, dynamic>.from(constraints));
    if (createOfferError != null) throw createOfferError!;
    return RTCSessionDescription('offer-sdp', 'offer');
  }

  @override
  Future<void> restartIce() async {
    restartIceCalls += 1;
    if (restartIceError != null) throw restartIceError!;
  }

  @override
  Future<void> setLocalDescription(RTCSessionDescription description) async {
    setLocalDescriptionCalls += 1;
  }

  @override
  Future<void> setRemoteDescription(RTCSessionDescription description) async {}

  void emitIce(RTCIceCandidate candidate) => _onIceCandidate?.call(candidate);
  void emitTrack(RTCTrackEvent event) => _onTrack?.call(event);
}

void main() {
  group('NiptoCallService reconnection', () {
    test(
      'disconnected moves to reconnecting and attempts ICE restart',
      () async {
        final phases = <NiptoCallPhase>[];
        final errors = <String>[];
        final signals = <Map<String, dynamic>>[];
        final peer = FakeNiptoCallPeer();
        final service = NiptoCallService(
          callId: 'call-1',
          mediaType: 'audio',
          isCaller: true,
          onPhaseChanged: phases.add,
          onRemoteStream: (_) {},
          onLocalStream: (_) {},
          onError: errors.add,
          sendSignal: (_, payload) async => signals.add(payload),
          getUserMedia: (_) async => _NoopMediaStream(),
          getIceServers: () async => const [],
          rpc: (_, {params}) async {},
          clearAndroidCommunicationDevice: () async {},
          reconnectTerminalTimeout: const Duration(milliseconds: 200),
          maxReconnectAttempts: 2,
        );
        service.debugAttachPeer(peer);

        service.debugHandleConnectionState(
          RTCPeerConnectionState.RTCPeerConnectionStateDisconnected,
        );
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(phases, contains(NiptoCallPhase.reconnecting));
        expect(peer.restartIceCalls, 1);
        expect(peer.createOfferCalls, 1);
        expect(peer.offerConstraints.single['iceRestart'], isTrue);
        expect(
          signals.any((s) => s['type'] == 'offer' && s['reconnect'] == true),
          isTrue,
        );
        expect(errors, isEmpty);

        await service.dispose();
      },
    );

    test(
      'duplicate disconnected events do not create extra reconnect attempts',
      () async {
        final phases = <NiptoCallPhase>[];
        final peer = FakeNiptoCallPeer();
        final service = NiptoCallService(
          callId: 'call-1',
          mediaType: 'audio',
          isCaller: true,
          onPhaseChanged: phases.add,
          onRemoteStream: (_) {},
          onLocalStream: (_) {},
          onError: (_) {},
          sendSignal: (_, __) async {},
          getUserMedia: (_) async => _NoopMediaStream(),
          getIceServers: () async => const [],
          rpc: (_, {params}) async {},
          clearAndroidCommunicationDevice: () async {},
          reconnectTerminalTimeout: const Duration(milliseconds: 200),
          maxReconnectAttempts: 2,
        );
        service.debugAttachPeer(peer);

        service.debugHandleConnectionState(
          RTCPeerConnectionState.RTCPeerConnectionStateDisconnected,
        );
        service.debugHandleConnectionState(
          RTCPeerConnectionState.RTCPeerConnectionStateDisconnected,
        );
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(peer.restartIceCalls, 1);
        expect(peer.createOfferCalls, 1);
        expect(phases.where((p) => p == NiptoCallPhase.reconnecting).length, 2);

        await service.dispose();
      },
    );

    test('reconnect retries are bounded and terminal cleanup runs', () async {
      final phases = <NiptoCallPhase>[];
      final errors = <String>[];
      final rpcs = <String>[];
      final peer = FakeNiptoCallPeer();
      final service = NiptoCallService(
        callId: 'call-1',
        mediaType: 'audio',
        isCaller: true,
        onPhaseChanged: phases.add,
        onRemoteStream: (_) {},
        onLocalStream: (_) {},
        onError: errors.add,
        sendSignal: (_, __) async {},
        getUserMedia: (_) async => _NoopMediaStream(),
        getIceServers: () async => const [],
        rpc: (name, {params}) async {
          rpcs.add('$name:${params?['p_reason']}');
        },
        clearAndroidCommunicationDevice: () async {},
        reconnectTerminalTimeout: const Duration(milliseconds: 250),
        maxReconnectAttempts: 2,
      );
      service.debugAttachPeer(peer);

      service.debugHandleConnectionState(
        RTCPeerConnectionState.RTCPeerConnectionStateDisconnected,
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(peer.restartIceCalls, 1);

      await service.debugAttemptReconnect();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(peer.restartIceCalls, 2);

      await service.debugAttemptReconnect();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(peer.restartIceCalls, 2);

      await Future<void>.delayed(const Duration(milliseconds: 300));
      expect(phases.last, NiptoCallPhase.ended);
      expect(phases, contains(NiptoCallPhase.failed));
      expect(errors, contains('The call lost its network connection.'));
      expect(rpcs, contains('end_nipto_call:connection_lost'));
      expect(peer.closeCalls, 1);
    });

    test('connected clears reconnect state', () async {
      final phases = <NiptoCallPhase>[];
      final peer = FakeNiptoCallPeer();
      final service = NiptoCallService(
        callId: 'call-1',
        mediaType: 'audio',
        isCaller: true,
        onPhaseChanged: phases.add,
        onRemoteStream: (_) {},
        onLocalStream: (_) {},
        onError: (_) {},
        sendSignal: (_, __) async {},
        getUserMedia: (_) async => _NoopMediaStream(),
        getIceServers: () async => const [],
        rpc: (_, {params}) async {},
        clearAndroidCommunicationDevice: () async {},
        reconnectTerminalTimeout: const Duration(milliseconds: 200),
        maxReconnectAttempts: 2,
      );
      service.debugAttachPeer(peer);

      service.debugHandleConnectionState(
        RTCPeerConnectionState.RTCPeerConnectionStateDisconnected,
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));
      service.debugHandleConnectionState(
        RTCPeerConnectionState.RTCPeerConnectionStateConnected,
      );
      await Future<void>.delayed(const Duration(milliseconds: 220));

      expect(phases, contains(NiptoCallPhase.reconnecting));
      expect(phases, contains(NiptoCallPhase.connected));
      expect(phases.last, NiptoCallPhase.connected);
      expect(service.isReconnecting, isFalse);

      await service.dispose();
    });
  });
}
