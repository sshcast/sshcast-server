package hub

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	sshcastv1 "stingr.net/go/sshcast-proto/gen/go/sshcast/v1"
	"stingr.net/go/sshcast-proto/pkg/auth"
)

func testSymmetricEnvelope(tag byte) *sshcastv1.EncryptedEnvelope {
	return &sshcastv1.EncryptedEnvelope{
		Version:    auth.E2EEVersionV3,
		Nonce:      bytes.Repeat([]byte{tag}, auth.AEADNonceSize),
		Ciphertext: bytes.Repeat([]byte{tag ^ 0x55}, auth.AEADTagSize+16),
	}
}

func testKemEnvelope(tag byte) *sshcastv1.EncryptedEnvelope {
	encap := make([]byte, auth.HybridKemEncapSize)
	encap[0] = auth.KemAlgHybridV3
	encap[1] = 0x04
	return &sshcastv1.EncryptedEnvelope{
		Version:          auth.E2EEVersionV3,
		KemEncapsulation: encap,
		Nonce:            bytes.Repeat([]byte{tag}, auth.AEADNonceSize),
		Ciphertext:       bytes.Repeat([]byte{tag ^ 0x33}, auth.AEADTagSize+16),
	}
}

func testKeyTag(b byte) []byte {
	return bytes.Repeat([]byte{b}, auth.KeyTagSize)
}

func TestMultiWorkstationKeyUnionAndRouting(t *testing.T) {
	reg := NewRegistry(200*time.Millisecond, 2*time.Second)
	userID := "sc_u_testuser"

	tagA := testKeyTag(0xaa)
	tagB := testKeyTag(0xbb)
	envA := testSymmetricEnvelope(0x11)
	envB := testSymmetricEnvelope(0x22)

	ws1, err := reg.RegisterWorkstation(userID, "ws1")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws1: %v", err)
	}
	ws2, err := reg.RegisterWorkstation(userID, "ws2")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws2: %v", err)
	}

	// ws1 pushes Key Tag A (input timestamp = 1000)
	if err := reg.UpdateWorkstationStatus(ws1, &sshcastv1.WorkstationStatus{
		LastInputEpochMs:   1000,
		KeyTags:            [][]byte{tagA},
		EncryptedKeys:      envA,
		KeysUpdatedAtUnixMs: 1100,
	}); err != nil {
		t.Fatalf("UpdateWorkstationStatus ws1: %v", err)
	}

	// ws2 pushes Key Tag B more recently (input timestamp = 2000)
	if err := reg.UpdateWorkstationStatus(ws2, &sshcastv1.WorkstationStatus{
		LastInputEpochMs:   2000,
		KeyTags:            [][]byte{tagB},
		EncryptedKeys:      envB,
		KeysUpdatedAtUnixMs: 2200,
	}); err != nil {
		t.Fatalf("UpdateWorkstationStatus ws2: %v", err)
	}

	// 1. GetEncryptedIdentities must return [ws2, ws1] ordered by workstation activity.
	identities := reg.GetEncryptedIdentities(userID)
	if len(identities) != 2 {
		t.Fatalf("expected 2 encrypted key sets across workstations, got %d", len(identities))
	}
	if identities[0].GetNodeId() != "ws2" || !bytes.Equal(identities[0].GetEncryptedKeys().GetCiphertext(), envB.GetCiphertext()) {
		t.Fatalf("expected most active workstation ws2 first, got %+v", identities[0])
	}
	if identities[1].GetNodeId() != "ws1" || !bytes.Equal(identities[1].GetEncryptedKeys().GetCiphertext(), envA.GetCiphertext()) {
		t.Fatalf("expected second workstation ws1 second, got %+v", identities[1])
	}

	// 2. RouteSignRequest for tagA must route directly to ws1 (which holds tagA), skipping ws2 even though ws2 is more active.
	go func() {
		select {
		case msg := <-ws1.SendCh:
			sr := msg.GetSignRequest()
			if sr == nil {
				return
			}
			reg.HandleSignAck(userID, "ws1", &sshcastv1.SignAck{RequestId: sr.GetRequestId()})
			reg.HandleSignResponse(userID, "ws1", &sshcastv1.SignResponse{
				RequestId:        sr.GetRequestId(),
				EncryptedPayload: testKemEnvelope(0x41),
				HandledByNodeId:  "ws1",
			})
		case <-time.After(time.Second):
		}
	}()

	resp, err := reg.RouteSignRequest(context.Background(), userID, &sshcastv1.SignRequest{
		RequestId:        "req-for-key-a",
		KeyTag:           tagA,
		EncryptedPayload: testKemEnvelope(0x51),
	})
	if err != nil {
		t.Fatalf("RouteSignRequest for tagA failed: %v", err)
	}
	if resp.GetHandledByNodeId() != "ws1" || resp.GetEncryptedPayload() == nil {
		t.Fatalf("expected tagA SignRequest to be handled by ws1 with encrypted payload, got %+v", resp)
	}

	// Ensure ws2 was never prompted for tagA.
	select {
	case msg := <-ws2.SendCh:
		t.Fatalf("ws2 should not have received SignRequest for tagA, but got: %+v", msg)
	default:
	}

	// 3. When ws1 disconnects while ws2 stays connected, GetEncryptedIdentities reflects only ws2's set.
	reg.UnregisterWorkstation(ws1)
	remaining := reg.GetEncryptedIdentities(userID)
	if len(remaining) != 1 || remaining[0].GetNodeId() != "ws2" {
		t.Fatalf("expected only ws2 after ws1 disconnected, got %+v", remaining)
	}
}

func TestWorkstationStatusValidationRejectsPlaintextAndMalformedEnvelopes(t *testing.T) {
	reg := NewRegistry(200*time.Millisecond, 2*time.Second)
	ws, err := reg.RegisterWorkstation("sc_u_val", "ws1")
	if err != nil {
		t.Fatalf("RegisterWorkstation: %v", err)
	}

	// Plaintext SSH keys must be rejected.
	if err := reg.UpdateWorkstationStatus(ws, &sshcastv1.WorkstationStatus{
		Keys: []*sshcastv1.PublicKey{{KeyBlob: []byte("ssh-ed25519-plain")}},
	}); !errors.Is(err, auth.ErrPlaintextProhibited) {
		t.Fatalf("expected ErrPlaintextProhibited for plaintext keys, got %v", err)
	}

	// Wrong-length key_tag must be rejected.
	if err := reg.UpdateWorkstationStatus(ws, &sshcastv1.WorkstationStatus{
		KeyTags:       [][]byte{{1, 2, 3}},
		EncryptedKeys: testSymmetricEnvelope(0x01),
	}); !errors.Is(err, auth.ErrInvalidKeyTag) {
		t.Fatalf("expected ErrInvalidKeyTag, got %v", err)
	}

	// Non-empty key_tags with missing encrypted_keys must be rejected.
	if err := reg.UpdateWorkstationStatus(ws, &sshcastv1.WorkstationStatus{
		KeyTags: [][]byte{testKeyTag(0x10)},
	}); !errors.Is(err, auth.ErrInvalidEncryptedEnv) {
		t.Fatalf("expected ErrInvalidEncryptedEnv for missing encrypted_keys, got %v", err)
	}

	// KEM encapsulation on symmetric WorkstationStatus.encrypted_keys must be rejected.
	if err := reg.UpdateWorkstationStatus(ws, &sshcastv1.WorkstationStatus{
		KeyTags:       [][]byte{testKeyTag(0x10)},
		EncryptedKeys: testKemEnvelope(0x10),
	}); !errors.Is(err, auth.ErrInvalidEncryptedEnv) {
		t.Fatalf("expected ErrInvalidEncryptedEnv for KEM envelope in WorkstationStatus, got %v", err)
	}

	// Presence-only status without keys or envelope succeeds.
	if err := reg.UpdateWorkstationStatus(ws, &sshcastv1.WorkstationStatus{
		LastInputEpochMs: 1234,
		Os:               "linux",
	}); err != nil {
		t.Fatalf("expected presence-only status to succeed, got %v", err)
	}
}

func TestCascadeAndCancelSignRequestToIgnoredWorkstation(t *testing.T) {
	// signAckTimeout = 100ms, signResponseTimeout = 300ms (cascadeInterval = 75ms)
	reg := NewRegistry(100*time.Millisecond, 300*time.Millisecond)
	userID := "sc_u_cascadeuser"
	sharedTag := testKeyTag(0xcc)

	ws1, err := reg.RegisterWorkstation(userID, "ws1-unattended")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws1-unattended: %v", err)
	}
	ws2, err := reg.RegisterWorkstation(userID, "ws2-attended")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws2-attended: %v", err)
	}

	if err := reg.UpdateWorkstationStatus(ws1, &sshcastv1.WorkstationStatus{
		LastInputEpochMs: 2000,
		KeyTags:          [][]byte{sharedTag},
		EncryptedKeys:    testSymmetricEnvelope(0x01),
	}); err != nil {
		t.Fatalf("UpdateWorkstationStatus ws1: %v", err)
	}
	if err := reg.UpdateWorkstationStatus(ws2, &sshcastv1.WorkstationStatus{
		LastInputEpochMs: 1000,
		KeyTags:          [][]byte{sharedTag},
		EncryptedKeys:    testSymmetricEnvelope(0x02),
	}); err != nil {
		t.Fatalf("UpdateWorkstationStatus ws2: %v", err)
	}

	ws1GotCancel := make(chan string, 1)
	go func() {
		// ws1 receives SignRequest and immediately SignAcks, but the user is away and ignores the modal
		msg1 := <-ws1.SendCh
		if sr := msg1.GetSignRequest(); sr != nil {
			reg.HandleSignAck(userID, "ws1-unattended", &sshcastv1.SignAck{RequestId: sr.GetRequestId()})
		}
		// Expect CancelSignRequest when ws2 answers after cascade
		msg2 := <-ws1.SendCh
		if cancel := msg2.GetCancelSignRequest(); cancel != nil {
			ws1GotCancel <- cancel.GetRequestId()
		}
	}()

	go func() {
		// ws2 receives the cascaded SignRequest and responds
		msg := <-ws2.SendCh
		if sr := msg.GetSignRequest(); sr != nil {
			reg.HandleSignResponse(userID, "ws2-attended", &sshcastv1.SignResponse{
				RequestId:        sr.GetRequestId(),
				EncryptedPayload: testKemEnvelope(0x77),
				HandledByNodeId:  "ws2-attended",
			})
		}
	}()

	resp, err := reg.RouteSignRequest(context.Background(), userID, &sshcastv1.SignRequest{
		RequestId:        "req-cascade-1",
		KeyTag:           sharedTag,
		EncryptedPayload: testKemEnvelope(0x66),
	})
	if err != nil {
		t.Fatalf("RouteSignRequest failed: %v", err)
	}
	if resp.GetHandledByNodeId() != "ws2-attended" || resp.GetEncryptedPayload() == nil {
		t.Fatalf("expected cascaded SignResponse from ws2-attended, got %+v", resp)
	}

	select {
	case canceledID := <-ws1GotCancel:
		if canceledID != "req-cascade-1" {
			t.Fatalf("unexpected CancelSignRequest ID on ws1: %q", canceledID)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for CancelSignRequest on ignored workstation ws1")
	}
}

func TestCachedKeysTTLEvictionAndSweeper(t *testing.T) {
	reg := NewRegistry(200*time.Millisecond, 2*time.Second)
	if reg.cachedKeysTTL != 24*time.Hour {
		t.Fatalf("expected default cachedKeysTTL of 24h, got %v", reg.cachedKeysTTL)
	}
	reg.SetCachedKeysTTL(100 * time.Millisecond)

	userID := "sc_u_ttluser"
	ws, err := reg.RegisterWorkstation(userID, "ws-ttl")
	if err != nil {
		t.Fatalf("RegisterWorkstation: %v", err)
	}
	if err := reg.UpdateWorkstationStatus(ws, &sshcastv1.WorkstationStatus{
		KeyTags:       [][]byte{testKeyTag(0xde)},
		EncryptedKeys: testSymmetricEnvelope(0xde),
	}); err != nil {
		t.Fatalf("UpdateWorkstationStatus: %v", err)
	}

	// Disconnect last workstation -> cached set remains until TTL elapses.
	reg.UnregisterWorkstation(ws)
	if got := reg.GetEncryptedIdentities(userID); len(got) != 1 {
		t.Fatalf("expected 1 cached encrypted key set before expiry, got %d", len(got))
	}

	// Sweeping before expiry must keep cached set.
	reg.PurgeExpiredCachedKeys(time.Now().Add(50 * time.Millisecond))
	if got := reg.GetEncryptedIdentities(userID); len(got) != 1 {
		t.Fatalf("expected cached set to survive early sweep, got %d", len(got))
	}

	// Sweeping past expiry clears cached set and removes empty user hub.
	reg.PurgeExpiredCachedKeys(time.Now().Add(200 * time.Millisecond))
	if got := reg.GetEncryptedIdentities(userID); len(got) != 0 {
		t.Fatalf("expected 0 cached encrypted key sets after PurgeExpiredCachedKeys, got %d", len(got))
	}
	if reg.getUserHub(userID) != nil {
		t.Fatalf("expected empty user hub to be removed after PurgeExpiredCachedKeys")
	}

	// Verify reconnecting cancels pending expiry, and StartSweeper evicts after disconnect.
	ws2, err := reg.RegisterWorkstation(userID, "ws-ttl-2")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws2: %v", err)
	}
	if err := reg.UpdateWorkstationStatus(ws2, &sshcastv1.WorkstationStatus{
		KeyTags:       [][]byte{testKeyTag(0xad)},
		EncryptedKeys: testSymmetricEnvelope(0xad),
	}); err != nil {
		t.Fatalf("UpdateWorkstationStatus ws2: %v", err)
	}
	reg.UnregisterWorkstation(ws2)

	ws3, err := reg.RegisterWorkstation(userID, "ws-ttl-3")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws3: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if got := reg.GetEncryptedIdentities(userID); len(got) != 1 {
		t.Fatalf("expected reconnecting workstation to pause cached-key expiry, got %d", len(got))
	}

	// Disconnect ws3 and let background sweeper clean up.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reg.StartSweeper(ctx, 20*time.Millisecond)
	reg.UnregisterWorkstation(ws3)

	time.Sleep(180 * time.Millisecond)
	if reg.getUserHub(userID) != nil {
		t.Fatalf("expected StartSweeper to evict expired user hub")
	}
}

func TestZellijRoutingDoesNotMutateSignedNodeIDs(t *testing.T) {
	reg := NewRegistry(200*time.Millisecond, 2*time.Second)
	userID := "sc_u_zellij"

	ws, err := reg.RegisterWorkstation(userID, "workstation-1")
	if err != nil {
		t.Fatalf("RegisterWorkstation: %v", err)
	}
	rs, err := reg.RegisterRelay(userID, "sunduk.infra.local")
	if err != nil {
		t.Fatalf("RegisterRelay: %v", err)
	}

	// Plaintext RelayZellijStatus must be ignored.
	reg.UpdateRelayZellijStatus(rs, &sshcastv1.RelayZellijStatus{
		NodeId:        "sunduk.infra.local",
		ZellijEnabled: true,
		Sessions:      []*sshcastv1.ZellijSessionInfo{{Name: "dev"}},
	})
	select {
	case msg := <-ws.SendCh:
		t.Fatalf("expected plaintext RelayZellijStatus to be ignored, got %+v", msg)
	default:
	}

	// Valid E2EE RelayZellijStatus is preserved and broadcast.
	encEnv := testKemEnvelope(0x99)
	reg.UpdateRelayZellijStatus(rs, &sshcastv1.RelayZellijStatus{
		NodeId:          "sunduk.infra.local",
		UpdatedAtUnixMs: 4242,
		EncryptedStatus: encEnv,
		RelaySignature:  []byte("relay-sig"),
	})
	select {
	case msg := <-ws.SendCh:
		hosts := msg.GetZellijHostList().GetHosts()
		if len(hosts) != 1 || hosts[0].GetEncryptedStatus() == nil || !bytes.Equal(hosts[0].GetRelaySignature(), []byte("relay-sig")) {
			t.Fatalf("unexpected ZellijHostList: %+v", hosts)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for ZellijHostList")
	}

	// Short hostname OPEN must NOT match or mutate RelayNodeId; server replies with CLOSE error.
	reg.RouteZellijFrameFromClient(userID, "workstation-1", &sshcastv1.ZellijTunnelFrame{
		TunnelId:     "tun-short",
		RelayNodeId:  "sunduk",
		ClientNodeId: "workstation-1",
		FrameType:    sshcastv1.ZellijFrameType_ZELLIJ_FRAME_TYPE_OPEN,
		Payload:      []byte("offer"),
	})
	select {
	case msg := <-rs.SendCh:
		t.Fatalf("short hostname frame must not reach relay, got %+v", msg)
	default:
	}
	select {
	case msg := <-ws.SendCh:
		closeFrame := msg.GetZellijFrame()
		if closeFrame == nil || closeFrame.GetFrameType() != sshcastv1.ZellijFrameType_ZELLIJ_FRAME_TYPE_CLOSE || closeFrame.GetErrorMessage() == "" {
			t.Fatalf("expected server-generated error CLOSE frame, got %+v", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for server-generated error CLOSE frame")
	}

	// Case-mismatched RelayNodeId must also be rejected without mutation.
	reg.RouteZellijFrameFromClient(userID, "workstation-1", &sshcastv1.ZellijTunnelFrame{
		TunnelId:     "tun-case",
		RelayNodeId:  "SUNDUK.INFRA.LOCAL",
		ClientNodeId: "workstation-1",
		FrameType:    sshcastv1.ZellijFrameType_ZELLIJ_FRAME_TYPE_OPEN,
		Payload:      []byte("offer"),
	})
	select {
	case msg := <-rs.SendCh:
		t.Fatalf("case-mismatched frame must not reach relay, got %+v", msg)
	default:
	}
	<-ws.SendCh // drain server CLOSE

	// Exact verbatim match routes untouched.
	exactFrame := &sshcastv1.ZellijTunnelFrame{
		TunnelId:        "tun-exact",
		RelayNodeId:     "sunduk.infra.local",
		ClientNodeId:    "workstation-1",
		FrameType:       sshcastv1.ZellijFrameType_ZELLIJ_FRAME_TYPE_OPEN,
		Payload:         []byte("encrypted-open"),
		SenderSignature: []byte("sig"),
	}
	reg.RouteZellijFrameFromClient(userID, "workstation-1", exactFrame)
	select {
	case msg := <-rs.SendCh:
		got := msg.GetZellijFrame()
		if got.GetRelayNodeId() != "sunduk.infra.local" || got.GetClientNodeId() != "workstation-1" || !bytes.Equal(got.GetSenderSignature(), []byte("sig")) {
			t.Fatalf("expected untouched frame at relay, got %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for exact frame at relay")
	}
}

func TestRegistrySafetyLimitsAndReconnect(t *testing.T) {
	defaults := DefaultLimits()
	if defaults.MaxWorkstationsPerUser != 16 || defaults.MaxRelaysPerUser != 64 ||
		defaults.MaxPendingSignsPerUser != 16 || defaults.MaxUsers != 10000 {
		t.Fatalf("unexpected DefaultLimits: %+v", defaults)
	}

	reg := NewRegistryWithLimits(200*time.Millisecond, 2*time.Second, Limits{
		MaxWorkstationsPerUser: 2,
		MaxRelaysPerUser:       2,
		MaxPendingSignsPerUser: 2,
		MaxUsers:               2,
	})

	u1 := "sc_u_user1"
	u2 := "sc_u_user2"
	u3 := "sc_u_user3"

	// 1. Workstation cap & same-nodeID reconnect
	ws1, err := reg.RegisterWorkstation(u1, "ws-1")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws-1: %v", err)
	}
	ws2, err := reg.RegisterWorkstation(u1, "ws-2")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws-2: %v", err)
	}
	if _, err := reg.RegisterWorkstation(u1, "ws-3"); !errors.Is(err, ErrTooManyWorkstations) {
		t.Fatalf("expected ErrTooManyWorkstations, got %v", err)
	}

	// Same nodeID reconnect succeeds without hitting MaxWorkstationsPerUser and closes old DoneCh.
	ws1Reconnect, err := reg.RegisterWorkstation(u1, "ws-1")
	if err != nil {
		t.Fatalf("reconnect RegisterWorkstation ws-1: %v", err)
	}
	select {
	case <-ws1.DoneCh:
	default:
		t.Fatal("expected old ws1 DoneCh to be closed on reconnect")
	}
	// Stale UnregisterWorkstation(ws1) must not remove ws1Reconnect.
	reg.UnregisterWorkstation(ws1)
	if _, err := reg.RegisterWorkstation(u1, "ws-3"); !errors.Is(err, ErrTooManyWorkstations) {
		t.Fatalf("expected stale unregister to preserve cap, got %v", err)
	}

	// Unregistering active ws2 frees a slot.
	reg.UnregisterWorkstation(ws2)
	ws3, err := reg.RegisterWorkstation(u1, "ws-3")
	if err != nil {
		t.Fatalf("RegisterWorkstation ws-3 after unregister: %v", err)
	}

	// 2. Relay cap & same-nodeID reconnect
	r1, err := reg.RegisterRelay(u1, "relay-1")
	if err != nil {
		t.Fatalf("RegisterRelay relay-1: %v", err)
	}
	r2, err := reg.RegisterRelay(u1, "relay-2")
	if err != nil {
		t.Fatalf("RegisterRelay relay-2: %v", err)
	}
	if _, err := reg.RegisterRelay(u1, "relay-3"); !errors.Is(err, ErrTooManyRelays) {
		t.Fatalf("expected ErrTooManyRelays, got %v", err)
	}
	r1Reconnect, err := reg.RegisterRelay(u1, "relay-1")
	if err != nil {
		t.Fatalf("reconnect RegisterRelay relay-1: %v", err)
	}
	select {
	case <-r1.DoneCh:
	default:
		t.Fatal("expected old r1 DoneCh to be closed on reconnect")
	}
	reg.UnregisterRelay(r1)
	reg.UnregisterRelay(r2)
	r3, err := reg.RegisterRelay(u1, "relay-3")
	if err != nil {
		t.Fatalf("RegisterRelay relay-3 after unregister: %v", err)
	}

	// 3. Pending SignRequest cap (MaxPendingSignsPerUser = 2)
	keyTag := testKeyTag(0x5a)
	if err := reg.UpdateWorkstationStatus(ws1Reconnect, &sshcastv1.WorkstationStatus{
		LastInputEpochMs: 5000,
		KeyTags:          [][]byte{keyTag},
		EncryptedKeys:    testSymmetricEnvelope(0x5a),
	}); err != nil {
		t.Fatalf("UpdateWorkstationStatus ws1Reconnect: %v", err)
	}
	// Disconnect ws3 so only ws1Reconnect receives prompts cleanly.
	reg.UnregisterWorkstation(ws3)

	type signResult struct {
		resp *sshcastv1.SignResponse
		err  error
	}
	res1Ch := make(chan signResult, 1)
	res2Ch := make(chan signResult, 1)
	go func() {
		resp, err := reg.RouteSignRequest(context.Background(), u1, &sshcastv1.SignRequest{
			RequestId:        "pending-1",
			KeyTag:           keyTag,
			EncryptedPayload: testKemEnvelope(0x01),
		})
		res1Ch <- signResult{resp: resp, err: err}
	}()
	go func() {
		resp, err := reg.RouteSignRequest(context.Background(), u1, &sshcastv1.SignRequest{
			RequestId:        "pending-2",
			KeyTag:           keyTag,
			EncryptedPayload: testKemEnvelope(0x02),
		})
		res2Ch <- signResult{resp: resp, err: err}
	}()

	// Acknowledge both pending SignRequests so both stay in uh.pending waiting for approval.
	acked := 0
	deadline := time.After(time.Second)
	for acked < 2 {
		select {
		case msg := <-ws1Reconnect.SendCh:
			sr := msg.GetSignRequest()
			if sr == nil {
				continue
			}
			reg.HandleSignAck(u1, "ws-1", &sshcastv1.SignAck{RequestId: sr.GetRequestId()})
			acked++
		case <-deadline:
			t.Fatal("timed out waiting for pending SignRequests on ws1Reconnect")
		}
	}

	// Third concurrent SignRequest must be rejected immediately with ErrTooManyPendingSigns.
	if _, err := reg.RouteSignRequest(context.Background(), u1, &sshcastv1.SignRequest{
		RequestId:        "pending-3",
		KeyTag:           keyTag,
		EncryptedPayload: testKemEnvelope(0x03),
	}); !errors.Is(err, ErrTooManyPendingSigns) {
		t.Fatalf("expected ErrTooManyPendingSigns, got %v", err)
	}

	// Respond to both in-flight requests to release pending slots.
	for _, reqID := range []string{"pending-1", "pending-2"} {
		reg.HandleSignResponse(u1, "ws-1", &sshcastv1.SignResponse{
			RequestId:        reqID,
			EncryptedPayload: testKemEnvelope(0x88),
			HandledByNodeId:  "ws-1",
		})
	}
	for _, ch := range []chan signResult{res1Ch, res2Ch} {
		res := <-ch
		if res.err != nil || res.resp.GetEncryptedPayload() == nil {
			t.Fatalf("expected pending SignRequest to succeed, got resp=%+v err=%v", res.resp, res.err)
		}
	}

	// 4. MaxUsers cap (MaxUsers = 2)
	wsU2, err := reg.RegisterWorkstation(u2, "ws-u2")
	if err != nil {
		t.Fatalf("RegisterWorkstation u2: %v", err)
	}
	if _, err := reg.RegisterWorkstation(u3, "ws-u3"); !errors.Is(err, ErrTooManyUsers) {
		t.Fatalf("expected ErrTooManyUsers for u3 workstation, got %v", err)
	}
	if _, err := reg.RegisterRelay(u3, "relay-u3"); !errors.Is(err, ErrTooManyUsers) {
		t.Fatalf("expected ErrTooManyUsers for u3 relay, got %v", err)
	}
	// Existing user u2 can still add a relay.
	if _, err := reg.RegisterRelay(u2, "relay-u2"); err != nil {
		t.Fatalf("expected existing user u2 to still register relay, got %v", err)
	}

	// Disconnecting all sessions for u1 (even with cachedEncryptedKeySets present) frees the user slot for u3.
	reg.UnregisterWorkstation(ws1Reconnect)
	reg.UnregisterRelay(r1Reconnect)
	reg.UnregisterRelay(r3)
	if len(reg.GetEncryptedIdentities(u1)) != 1 {
		t.Fatalf("expected u1 cached encrypted key sets to still be available while capacity exists")
	}
	wsU3, err := reg.RegisterWorkstation(u3, "ws-u3")
	if err != nil {
		t.Fatalf("expected u3 to succeed after u1 became inactive, got %v", err)
	}
	reg.UnregisterWorkstation(wsU2)
	reg.UnregisterWorkstation(wsU3)
}
