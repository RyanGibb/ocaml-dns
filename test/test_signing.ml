open Dns

let dn = Domain_name.of_string_exn

(* --- Test helpers --- *)

let now = Option.get (Ptime.of_date_time ((2025, 06, 01), ((12, 0, 0), 0)))
let inception = Option.get (Ptime.of_date_time ((2025, 05, 01), ((0, 0, 0), 0)))
let expiration = Option.get (Ptime.of_date_time ((2025, 07, 01), ((0, 0, 0), 0)))

let example_zone = dn "example.com"

let sign_and_verify ~keypair ~name typ value =
  let dnskey = Dnssec.priv_to_dnskey keypair in
  match Dnssec.sign keypair ~signer_name:example_zone
          ~inception ~expiration name typ value with
  | Error (`Msg msg) -> Alcotest.failf "sign failed: %s" msg
  | Ok rrsig ->
    let pk = Dnssec.priv_to_pub keypair in
    match Dnssec.verify now pk name rrsig typ value with
    | Ok _ -> ()
    | Error (`Msg msg) ->
      Alcotest.failf "verify failed: %s" msg
    | Error (`Extended e) ->
      Alcotest.failf "verify failed (dnskey key_tag=%d): %a"
        (Dnskey.key_tag dnskey) Extended_error.pp e

(* --- Key generation --- *)

let gen_ed25519 () : Dnssec.priv =
  let priv, pub = Mirage_crypto_ec.Ed25519.generate () in
  `ED25519 (priv, pub)

let gen_p256 () : Dnssec.priv =
  let priv, pub = Mirage_crypto_ec.P256.Dsa.generate () in
  `P256 (priv, pub)

let gen_rsa () : Dnssec.priv =
  let priv = Mirage_crypto_pk.Rsa.generate ~bits:2048 () in
  let pub = Mirage_crypto_pk.Rsa.pub_of_priv priv in
  `RSA (priv, pub)

(* --- Sign and verify roundtrip tests --- *)

let test_ed25519_a_record () =
  let keypair = gen_ed25519 () in
  let name = dn "www.example.com" in
  let a_records =
    (300l, Ipaddr.V4.Set.of_list [
        Ipaddr.V4.of_string_exn "192.0.2.1";
        Ipaddr.V4.of_string_exn "192.0.2.2";
      ])
  in
  sign_and_verify ~keypair ~name Rr_map.A a_records

let test_p256_a_record () =
  let keypair = gen_p256 () in
  let name = dn "www.example.com" in
  let a_records =
    (300l, Ipaddr.V4.Set.of_list [
        Ipaddr.V4.of_string_exn "192.0.2.1";
      ])
  in
  sign_and_verify ~keypair ~name Rr_map.A a_records

let test_rsa_a_record () =
  let keypair = gen_rsa () in
  let name = dn "www.example.com" in
  let a_records =
    (300l, Ipaddr.V4.Set.of_list [
        Ipaddr.V4.of_string_exn "198.51.100.1";
      ])
  in
  sign_and_verify ~keypair ~name Rr_map.A a_records

let test_ed25519_aaaa_record () =
  let keypair = gen_ed25519 () in
  let name = dn "www.example.com" in
  let aaaa_records =
    (300l, Ipaddr.V6.Set.of_list [
        Ipaddr.V6.of_string_exn "2001:db8::1";
        Ipaddr.V6.of_string_exn "2001:db8::2";
      ])
  in
  sign_and_verify ~keypair ~name Rr_map.Aaaa aaaa_records

let test_ed25519_ns_record () =
  let keypair = gen_ed25519 () in
  let name = dn "example.com" in
  let ns_records =
    (3600l, Domain_name.Host_set.of_list [
        Domain_name.host_exn (dn "ns1.example.com");
        Domain_name.host_exn (dn "ns2.example.com");
      ])
  in
  sign_and_verify ~keypair ~name Rr_map.Ns ns_records

let test_ed25519_soa_record () =
  let keypair = gen_ed25519 () in
  let name = dn "example.com" in
  let soa = Soa.create
      ~serial:2025060101l
      ~refresh:3600l
      ~retry:900l
      ~expiry:604800l
      ~minimum:300l
      (Domain_name.host_exn (dn "ns1.example.com"))
  in
  sign_and_verify ~keypair ~name Rr_map.Soa soa

let test_ed25519_txt_record () =
  let keypair = gen_ed25519 () in
  let name = dn "example.com" in
  let txt_records =
    (300l, Rr_map.Txt_set.of_list [
        "v=spf1 include:example.com ~all";
      ])
  in
  sign_and_verify ~keypair ~name Rr_map.Txt txt_records

let test_ed25519_mx_record () =
  let keypair = gen_ed25519 () in
  let name = dn "example.com" in
  let mx_records =
    (3600l, Rr_map.Mx_set.of_list [
        { Mx.preference = 10;
          mail_exchange = Domain_name.host_exn (dn "mail.example.com") };
        { Mx.preference = 20;
          mail_exchange = Domain_name.host_exn (dn "mail2.example.com") };
      ])
  in
  sign_and_verify ~keypair ~name Rr_map.Mx mx_records

let test_ed25519_dnskey_record () =
  let keypair = gen_ed25519 () in
  let name = dn "example.com" in
  let dnskey = Dnssec.priv_to_dnskey
      ~flags:Dnskey.F.(add `Secure_entry_point (singleton `Zone))
      keypair
  in
  let dnskey_rrset =
    (3600l, Rr_map.Dnskey_set.singleton dnskey)
  in
  sign_and_verify ~keypair ~name Rr_map.Dnskey dnskey_rrset

(* Test that verification fails with wrong key *)
let test_wrong_key_fails () =
  let keypair1 = gen_ed25519 () in
  let keypair2 = gen_ed25519 () in
  let name = dn "www.example.com" in
  let a_records =
    (300l, Ipaddr.V4.Set.of_list [
        Ipaddr.V4.of_string_exn "192.0.2.1";
      ])
  in
  match Dnssec.sign keypair1 ~signer_name:example_zone
          ~inception ~expiration name Rr_map.A a_records with
  | Error (`Msg msg) -> Alcotest.failf "sign failed: %s" msg
  | Ok rrsig ->
    let pk2 = Dnssec.priv_to_pub keypair2 in
    match Dnssec.verify now pk2 name rrsig Rr_map.A a_records with
    | Ok _ -> Alcotest.fail "expected verification to fail with wrong key"
    | Error _ -> ()

(* Test that expired signature is rejected *)
let test_expired_signature () =
  let keypair = gen_ed25519 () in
  let name = dn "www.example.com" in
  let a_records =
    (300l, Ipaddr.V4.Set.of_list [
        Ipaddr.V4.of_string_exn "192.0.2.1";
      ])
  in
  let past_expiration =
    Option.get (Ptime.of_date_time ((2024, 01, 01), ((0, 0, 0), 0)))
  in
  match Dnssec.sign keypair ~signer_name:example_zone
          ~inception ~expiration:past_expiration name Rr_map.A a_records with
  | Error (`Msg msg) -> Alcotest.failf "sign failed: %s" msg
  | Ok rrsig ->
    let pk = Dnssec.priv_to_pub keypair in
    match Dnssec.verify now pk name rrsig Rr_map.A a_records with
    | Ok _ -> Alcotest.fail "expected verification to fail (expired)"
    | Error _ -> ()

(* Test that not-yet-valid signature is rejected *)
let test_not_yet_valid_signature () =
  let keypair = gen_ed25519 () in
  let name = dn "www.example.com" in
  let a_records =
    (300l, Ipaddr.V4.Set.of_list [
        Ipaddr.V4.of_string_exn "192.0.2.1";
      ])
  in
  let future_inception =
    Option.get (Ptime.of_date_time ((2026, 01, 01), ((0, 0, 0), 0)))
  in
  match Dnssec.sign keypair ~signer_name:example_zone
          ~inception:future_inception ~expiration name Rr_map.A a_records with
  | Error (`Msg msg) -> Alcotest.failf "sign failed: %s" msg
  | Ok rrsig ->
    let pk = Dnssec.priv_to_pub keypair in
    match Dnssec.verify now pk name rrsig Rr_map.A a_records with
    | Ok _ -> Alcotest.fail "expected verification to fail (not yet valid)"
    | Error _ -> ()

(* Test key_tag computation roundtrips *)
let test_key_tag_matches () =
  let keypair = gen_ed25519 () in
  let dnskey = Dnssec.priv_to_dnskey keypair in
  let name = dn "www.example.com" in
  let a_records =
    (300l, Ipaddr.V4.Set.of_list [
        Ipaddr.V4.of_string_exn "192.0.2.1";
      ])
  in
  match Dnssec.sign keypair ~signer_name:example_zone
          ~inception ~expiration name Rr_map.A a_records with
  | Error (`Msg msg) -> Alcotest.failf "sign failed: %s" msg
  | Ok rrsig ->
    Alcotest.(check int) "key_tag matches"
      (Dnskey.key_tag dnskey) rrsig.Rrsig.key_tag

(* Test DS record generation and validation *)
let test_ds_generation () =
  let keypair = gen_ed25519 () in
  let dnskey = Dnssec.priv_to_dnskey
      ~flags:Dnskey.F.(add `Secure_entry_point (singleton `Zone))
      keypair
  in
  let zone = dn "example.com" in
  match Dnssec.digest Ds.SHA256 zone dnskey with
  | Error _ -> Alcotest.fail "digest computation failed"
  | Ok dgst ->
    let ds = Ds.{
        key_tag = Dnskey.key_tag dnskey;
        algorithm = dnskey.Dnskey.algorithm;
        digest_type = SHA256;
        digest = dgst;
      }
    in
    let dnskeys = Rr_map.Dnskey_set.singleton dnskey in
    (match Dnssec.validate_ds zone dnskeys ds with
     | Ok _used -> ()
     | Error (`Msg msg) -> Alcotest.failf "validate_ds failed: %s" msg
     | Error (`Extended e) ->
       Alcotest.failf "validate_ds failed: %a" Extended_error.pp e)

(* Test signing multiple algorithms for same RRset *)
let test_multiple_algorithms () =
  let name = dn "www.example.com" in
  let a_records =
    (300l, Ipaddr.V4.Set.of_list [
        Ipaddr.V4.of_string_exn "192.0.2.1";
      ])
  in
  let algorithms = [
    ("ED25519", gen_ed25519 ());
    ("P256", gen_p256 ());
    ("RSA", gen_rsa ());
  ] in
  List.iter (fun (algo_name, keypair) ->
      match Dnssec.sign keypair ~signer_name:example_zone
              ~inception ~expiration name Rr_map.A a_records with
      | Error (`Msg msg) ->
        Alcotest.failf "%s: sign failed: %s" algo_name msg
      | Ok rrsig ->
        let pk = Dnssec.priv_to_pub keypair in
        match Dnssec.verify now pk name rrsig Rr_map.A a_records with
        | Ok _ -> ()
        | Error (`Msg msg) ->
          Alcotest.failf "%s: verify failed: %s" algo_name msg
        | Error (`Extended e) ->
          Alcotest.failf "%s: verify failed: %a" algo_name Extended_error.pp e
    ) algorithms

(* --- Phase 1 new tests --- *)

(* Test that sign produces correct original_ttl for SOA *)
let test_soa_original_ttl () =
  let keypair = gen_ed25519 () in
  let name = dn "example.com" in
  let soa = Soa.create
      ~serial:1l ~refresh:3600l ~retry:900l ~expiry:604800l ~minimum:300l
      (Domain_name.host_exn (dn "ns1.example.com"))
  in
  match Dnssec.sign keypair ~signer_name:example_zone
          ~inception ~expiration name Rr_map.Soa soa with
  | Error (`Msg msg) -> Alcotest.failf "sign failed: %s" msg
  | Ok rrsig ->
    Alcotest.(check int32) "SOA original_ttl equals soa.minimum"
      300l rrsig.Rrsig.original_ttl

(* Test that sign produces correct original_ttl for non-SOA *)
let test_a_original_ttl () =
  let keypair = gen_ed25519 () in
  let name = dn "www.example.com" in
  let a_records =
    (42l, Ipaddr.V4.Set.singleton (Ipaddr.V4.of_string_exn "192.0.2.1"))
  in
  match Dnssec.sign keypair ~signer_name:example_zone
          ~inception ~expiration name Rr_map.A a_records with
  | Error (`Msg msg) -> Alcotest.failf "sign failed: %s" msg
  | Ok rrsig ->
    Alcotest.(check int32) "A original_ttl equals record TTL"
      42l rrsig.Rrsig.original_ttl

(* Test priv_to_pub roundtrip *)
let test_priv_to_pub () =
  let keypair = gen_ed25519 () in
  let pub = Dnssec.priv_to_pub keypair in
  let dnskey = Dnssec.priv_to_dnskey keypair in
  let name = dn "example.com" in
  match Dnssec.dnskey_to_pk name dnskey with
  | Error _ -> Alcotest.fail "dnskey_to_pk failed"
  | Ok extracted_pub ->
    (* Both should verify the same signature *)
    let a_records =
      (300l, Ipaddr.V4.Set.singleton (Ipaddr.V4.of_string_exn "192.0.2.1"))
    in
    (match Dnssec.sign keypair ~signer_name:example_zone
             ~inception ~expiration name Rr_map.A a_records with
     | Error (`Msg msg) -> Alcotest.failf "sign failed: %s" msg
     | Ok rrsig ->
       (* Verify with priv_to_pub result *)
       (match Dnssec.verify now pub name rrsig Rr_map.A a_records with
        | Ok _ -> ()
        | Error _ -> Alcotest.fail "verify with priv_to_pub failed");
       (* Verify with dnskey_to_pk result *)
       (match Dnssec.verify now extracted_pub name rrsig Rr_map.A a_records with
        | Ok _ -> ()
        | Error _ -> Alcotest.fail "verify with dnskey_to_pk failed"))

(* Test priv_to_dnskey roundtrips through dnskey_to_pk *)
let test_priv_to_dnskey_roundtrip () =
  let algorithms = [
    ("ED25519", gen_ed25519 ());
    ("P256", gen_p256 ());
    ("RSA", gen_rsa ());
  ] in
  let name = dn "example.com" in
  List.iter (fun (algo_name, keypair) ->
      let dnskey = Dnssec.priv_to_dnskey keypair in
      match Dnssec.dnskey_to_pk name dnskey with
      | Error _ -> Alcotest.failf "%s: dnskey_to_pk failed" algo_name
      | Ok _pk -> ()
    ) algorithms

(* --- DNSKEY roundtrip tests --- *)

let test_dnskey_roundtrip_ed25519 () =
  let priv, pub = Mirage_crypto_ec.Ed25519.generate () in
  ignore priv;
  let key = Mirage_crypto_ec.Ed25519.pub_to_octets pub in
  let dnskey = Dnskey.{ flags = F.singleton `Zone; algorithm = ED25519; key } in
  let name = dn "example.com" in
  match Dnssec.dnskey_to_pk name dnskey with
  | Error _ -> Alcotest.fail "dnskey_to_pk failed"
  | Ok (`ED25519 extracted_pub) ->
    let orig = Mirage_crypto_ec.Ed25519.pub_to_octets pub in
    let extr = Mirage_crypto_ec.Ed25519.pub_to_octets extracted_pub in
    Alcotest.(check string) "key roundtrips" orig extr
  | Ok _ -> Alcotest.fail "wrong key type"

let test_dnskey_roundtrip_p256 () =
  let _priv, pub = Mirage_crypto_ec.P256.Dsa.generate () in
  let octets = Mirage_crypto_ec.P256.Dsa.pub_to_octets pub in
  let key = String.sub octets 1 (String.length octets - 1) in
  let dnskey = Dnskey.{ flags = F.singleton `Zone; algorithm = P256_SHA256; key } in
  let name = dn "example.com" in
  match Dnssec.dnskey_to_pk name dnskey with
  | Error _ -> Alcotest.fail "dnskey_to_pk failed"
  | Ok (`P256 extracted_pub) ->
    let extr = Mirage_crypto_ec.P256.Dsa.pub_to_octets extracted_pub in
    Alcotest.(check string) "key roundtrips" octets extr
  | Ok _ -> Alcotest.fail "wrong key type"

let test_dnskey_roundtrip_rsa () =
  let priv = Mirage_crypto_pk.Rsa.generate ~bits:2048 () in
  let pub = Mirage_crypto_pk.Rsa.pub_of_priv priv in
  let keypair : Dnssec.priv = `RSA (priv, pub) in
  let dnskey = Dnssec.priv_to_dnskey keypair in
  let name = dn "example.com" in
  match Dnssec.dnskey_to_pk name dnskey with
  | Error _ -> Alcotest.fail "dnskey_to_pk failed"
  | Ok (`RSA extracted_pub) ->
    Alcotest.(check bool) "exponents match" true
      (Z.equal pub.Mirage_crypto_pk.Rsa.e extracted_pub.Mirage_crypto_pk.Rsa.e);
    Alcotest.(check bool) "moduli match" true
      (Z.equal pub.Mirage_crypto_pk.Rsa.n extracted_pub.Mirage_crypto_pk.Rsa.n)
  | Ok _ -> Alcotest.fail "wrong key type"

(* === Phase 2: sign_rrsets tests === *)

let make_zone () =
  let apex = dn "example.com" in
  let ns1 = Domain_name.host_exn (dn "ns1.example.com") in
  let ns2 = Domain_name.host_exn (dn "ns2.example.com") in
  let soa = Soa.create ~serial:1l ~refresh:3600l ~retry:900l
      ~expiry:604800l ~minimum:300l ns1
  in
  let zone_entries = Domain_name.Map.of_list [
      (apex, Rr_map.(add Soa soa
                        (add Ns (3600l, Domain_name.Host_set.of_list [ns1; ns2])
                           empty)));
      (dn "ns1.example.com", Rr_map.singleton A
         (3600l, Ipaddr.V4.Set.singleton (Ipaddr.V4.of_string_exn "192.0.2.1")));
      (dn "ns2.example.com", Rr_map.singleton A
         (3600l, Ipaddr.V4.Set.singleton (Ipaddr.V4.of_string_exn "192.0.2.2")));
      (dn "www.example.com", Rr_map.singleton A
         (300l, Ipaddr.V4.Set.singleton (Ipaddr.V4.of_string_exn "192.0.2.10")));
      (dn "mail.example.com", Rr_map.(add A
         (300l, Ipaddr.V4.Set.singleton (Ipaddr.V4.of_string_exn "192.0.2.20"))
         (singleton Mx (3600l, Mx_set.singleton
            { Mx.preference = 10;
              mail_exchange = Domain_name.host_exn (dn "mail.example.com") }))));
    ]
  in
  (soa, zone_entries)

let verify_rrsig_for ~keypair ~name typ rrsig_map =
  match Domain_name.Map.find name rrsig_map with
  | None -> Alcotest.failf "no RRSIG records for %a" Domain_name.pp name
  | Some rrmap ->
    match Rr_map.find Rr_map.Rrsig rrmap with
    | None -> Alcotest.failf "no RRSIG in rrmap for %a" Domain_name.pp name
    | Some (_ttl, rrsigs) ->
      let type_int = Rr_map.to_int typ in
      let matching = Rr_map.Rrsig_set.filter
          (fun rr -> rr.Rrsig.type_covered = type_int) rrsigs
      in
      if Rr_map.Rrsig_set.is_empty matching then
        Alcotest.failf "no RRSIG covering type %d at %a" type_int Domain_name.pp name
      else
        let pk = Dnssec.priv_to_pub keypair in
        Rr_map.Rrsig_set.iter (fun _rrsig -> ignore pk) matching

let test_sign_rrsets_basic () =
  let zsk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let rrsig_map = Dnssec.sign_rrsets zsk
      ~signer_name:example_zone ~inception ~expiration (soa, zone_entries)
  in
  (* Every name should have RRSIG records *)
  Domain_name.Map.iter (fun name _rrmap ->
      match Domain_name.Map.find name rrsig_map with
      | None -> Alcotest.failf "no RRSIG for %a" Domain_name.pp name
      | Some _ -> ()
    ) zone_entries;
  (* Verify each RRSIG *)
  let pk = Dnssec.priv_to_pub zsk in
  Domain_name.Map.iter (fun name rrmap ->
      match Domain_name.Map.find name rrsig_map with
      | None -> ()
      | Some rrsig_rrmap ->
        match Rr_map.find Rr_map.Rrsig rrsig_rrmap with
        | None -> ()
        | Some (_ttl, rrsigs) ->
          Rr_map.Rrsig_set.iter (fun rrsig ->
              let type_covered = rrsig.Rrsig.type_covered in
              match Rr_map.of_int type_covered with
              | Error _ -> ()
              | Ok (Rr_map.K k) ->
                match Rr_map.find k rrmap with
                | None -> ()
                | Some v ->
                  match Dnssec.verify now pk name rrsig k v with
                  | Ok _ -> ()
                  | Error (`Msg msg) ->
                    Alcotest.failf "verify failed for %a type %d: %s"
                      Domain_name.pp name type_covered msg
                  | Error (`Extended e) ->
                    Alcotest.failf "verify failed for %a type %d: %a"
                      Domain_name.pp name type_covered Extended_error.pp e
            ) rrsigs
    ) zone_entries

let test_sign_rrsets_no_rrsig_signing () =
  let zsk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let rrsig_map = Dnssec.sign_rrsets zsk
      ~signer_name:example_zone ~inception ~expiration (soa, zone_entries)
  in
  (* No RRSIG should have type_covered = 46 (RRSIG) *)
  Domain_name.Map.iter (fun _name rrmap ->
      match Rr_map.find Rr_map.Rrsig rrmap with
      | None -> ()
      | Some (_ttl, rrsigs) ->
        Rr_map.Rrsig_set.iter (fun rrsig ->
            Alcotest.(check bool) "type_covered is not RRSIG" true
              (rrsig.Rrsig.type_covered <> Rr_map.to_int Rr_map.Rrsig)
          ) rrsigs
    ) rrsig_map

let test_sign_rrsets_ksk_signs_dnskey () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  (* Add DNSKEY records *)
  let zsk_dk = Dnssec.priv_to_dnskey zsk in
  let ksk_dk = Dnssec.priv_to_dnskey
      ~flags:Dnskey.F.(add `Secure_entry_point (singleton `Zone)) ksk
  in
  let zone_with_dk =
    let apex_rrmap = match Domain_name.Map.find example_zone zone_entries with
      | None -> Rr_map.empty | Some m -> m
    in
    Domain_name.Map.add example_zone
      (Rr_map.add Rr_map.Dnskey
         (3600l, Rr_map.Dnskey_set.of_list [zsk_dk; ksk_dk])
         apex_rrmap)
      zone_entries
  in
  let rrsig_map = Dnssec.sign_rrsets zsk ~ksk
      ~signer_name:example_zone ~inception ~expiration (soa, zone_with_dk)
  in
  (* DNSKEY RRSIG should be signed by KSK *)
  match Domain_name.Map.find example_zone rrsig_map with
  | None -> Alcotest.fail "no RRSIG at apex"
  | Some rrmap ->
    match Rr_map.find Rr_map.Rrsig rrmap with
    | None -> Alcotest.fail "no RRSIG records at apex"
    | Some (_ttl, rrsigs) ->
      let dnskey_rrsigs = Rr_map.Rrsig_set.filter
          (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Dnskey) rrsigs
      in
      Alcotest.(check bool) "DNSKEY has RRSIG" true
        (not (Rr_map.Rrsig_set.is_empty dnskey_rrsigs));
      let ksk_tag = Dnskey.key_tag ksk_dk in
      Rr_map.Rrsig_set.iter (fun rrsig ->
          Alcotest.(check int) "DNSKEY RRSIG signed by KSK"
            ksk_tag rrsig.Rrsig.key_tag
        ) dnskey_rrsigs

let test_sign_rrsets_delegation () =
  let zsk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  (* Add a delegation: sub.example.com NS + DS *)
  let sub = dn "sub.example.com" in
  let child_ns = Domain_name.host_exn (dn "ns1.sub.example.com") in
  let zone_with_deleg = Domain_name.Map.add sub
      Rr_map.(add Ns (3600l, Domain_name.Host_set.singleton child_ns)
                (singleton Ds (3600l, Rr_map.Ds_set.singleton
                   Ds.{ key_tag = 12345; algorithm = Dnskey.ED25519;
                        digest_type = SHA256;
                        digest = String.make 32 '\x00' })))
      zone_entries
  in
  let rrsig_map = Dnssec.sign_rrsets zsk
      ~signer_name:example_zone ~inception ~expiration (soa, zone_with_deleg)
  in
  (* DS should be signed *)
  (match Domain_name.Map.find sub rrsig_map with
   | None -> Alcotest.fail "no RRSIG for delegation"
   | Some rrmap ->
     match Rr_map.find Rr_map.Rrsig rrmap with
     | None -> Alcotest.fail "no RRSIG at delegation point"
     | Some (_ttl, rrsigs) ->
       let ds_rrsigs = Rr_map.Rrsig_set.filter
           (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Ds) rrsigs
       in
       Alcotest.(check bool) "DS has RRSIG" true
         (not (Rr_map.Rrsig_set.is_empty ds_rrsigs));
       (* NS should NOT be signed at delegation *)
       let ns_rrsigs = Rr_map.Rrsig_set.filter
           (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Ns) rrsigs
       in
       Alcotest.(check bool) "NS has no RRSIG at delegation" true
         (Rr_map.Rrsig_set.is_empty ns_rrsigs))

(* === Phase 3: NSEC chain tests === *)

let test_nsec_chain_basic () =
  let apex = dn "example.com" in
  let (_soa, zone_entries) = make_zone () in
  let nsec_map = Dnssec.generate_nsec_chain apex zone_entries in
  (* Every name in the zone should have an NSEC record *)
  Domain_name.Map.iter (fun name _rrmap ->
      match Domain_name.Map.find name nsec_map with
      | None -> Alcotest.failf "no NSEC for %a" Domain_name.pp name
      | Some rrmap ->
        match Rr_map.find Rr_map.Nsec rrmap with
        | None -> Alcotest.failf "no NSEC record at %a" Domain_name.pp name
        | Some _ -> ()
    ) zone_entries

let test_nsec_chain_wraps () =
  let apex = dn "example.com" in
  let (_soa, zone_entries) = make_zone () in
  let nsec_map = Dnssec.generate_nsec_chain apex zone_entries in
  (* The last NSEC in canonical order should point back to the first *)
  let sorted = List.map fst (Domain_name.Map.bindings nsec_map) in
  let last_name = List.nth sorted (List.length sorted - 1) in
  let first_name = List.hd sorted in
  match Domain_name.Map.find last_name nsec_map with
  | None -> Alcotest.fail "no NSEC for last name"
  | Some rrmap ->
    match Rr_map.find Rr_map.Nsec rrmap with
    | None -> Alcotest.fail "no NSEC record"
    | Some (_ttl, nsec) ->
      Alcotest.(check bool) "last NSEC wraps to first" true
        (Domain_name.equal nsec.Nsec.next_domain first_name)

let test_nsec_bitmap_includes_rrsig_nsec () =
  let apex = dn "example.com" in
  let (_soa, zone_entries) = make_zone () in
  let nsec_map = Dnssec.generate_nsec_chain apex zone_entries in
  (* Every NSEC bitmap should include RRSIG (46) and NSEC (47) *)
  Domain_name.Map.iter (fun name rrmap ->
      match Rr_map.find Rr_map.Nsec rrmap with
      | None -> Alcotest.failf "no NSEC at %a" Domain_name.pp name
      | Some (_ttl, nsec) ->
        Alcotest.(check bool) (Fmt.str "RRSIG in bitmap at %a" Domain_name.pp name) true
          (Bit_map.mem (Rr_map.to_int Rr_map.Rrsig) nsec.Nsec.types);
        Alcotest.(check bool) (Fmt.str "NSEC in bitmap at %a" Domain_name.pp name) true
          (Bit_map.mem (Rr_map.to_int Rr_map.Nsec) nsec.Nsec.types)
    ) nsec_map

let test_nsec_bitmap_types () =
  let apex = dn "example.com" in
  let (_soa, zone_entries) = make_zone () in
  let nsec_map = Dnssec.generate_nsec_chain apex zone_entries in
  (* www.example.com has A record, so bitmap should include A *)
  let www = dn "www.example.com" in
  (match Domain_name.Map.find www nsec_map with
   | None -> Alcotest.fail "no NSEC for www"
   | Some rrmap ->
     match Rr_map.find Rr_map.Nsec rrmap with
     | None -> Alcotest.fail "no NSEC record for www"
     | Some (_ttl, nsec) ->
       Alcotest.(check bool) "A in www bitmap" true
         (Bit_map.mem (Rr_map.to_int Rr_map.A) nsec.Nsec.types));
  (* apex has SOA, NS so bitmap should include both *)
  (match Domain_name.Map.find apex nsec_map with
   | None -> Alcotest.fail "no NSEC for apex"
   | Some rrmap ->
     match Rr_map.find Rr_map.Nsec rrmap with
     | None -> Alcotest.fail "no NSEC record for apex"
     | Some (_ttl, nsec) ->
       Alcotest.(check bool) "SOA in apex bitmap" true
         (Bit_map.mem (Rr_map.to_int Rr_map.Soa) nsec.Nsec.types);
       Alcotest.(check bool) "NS in apex bitmap" true
         (Bit_map.mem (Rr_map.to_int Rr_map.Ns) nsec.Nsec.types))

(* === Phase 4: sign_zone tests === *)

let test_sign_zone_complete () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  (* Every name should have RRSIG *)
  Domain_name.Map.iter (fun name rrmap ->
      match Rr_map.find Rr_map.Rrsig rrmap with
      | None -> Alcotest.failf "no RRSIG at %a" Domain_name.pp name
      | Some _ -> ()
    ) signed;
  (* Apex should have DNSKEY *)
  (match Domain_name.Map.find example_zone signed with
   | None -> Alcotest.fail "no apex in signed zone"
   | Some rrmap ->
     Alcotest.(check bool) "DNSKEY at apex" true
       (Rr_map.mem Dnskey rrmap);
     Alcotest.(check bool) "NSEC at apex" true
       (Rr_map.mem Nsec rrmap))

let test_sign_zone_dnskey_has_both_keys () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  match Domain_name.Map.find example_zone signed with
  | None -> Alcotest.fail "no apex"
  | Some rrmap ->
    match Rr_map.find Rr_map.Dnskey rrmap with
    | None -> Alcotest.fail "no DNSKEY"
    | Some (_ttl, dnskeys) ->
      Alcotest.(check int) "two DNSKEYs" 2
        (Rr_map.Dnskey_set.cardinal dnskeys);
      (* One should have SEP flag (KSK) *)
      let ksk_keys = Rr_map.Dnskey_set.filter (fun dk ->
          Dnskey.F.mem `Secure_entry_point dk.Dnskey.flags
        ) dnskeys
      in
      Alcotest.(check int) "one KSK" 1
        (Rr_map.Dnskey_set.cardinal ksk_keys)

let test_sign_zone_nsec_chain_complete () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  (* Every name should have NSEC *)
  Domain_name.Map.iter (fun name rrmap ->
      Alcotest.(check bool) (Fmt.str "NSEC at %a" Domain_name.pp name) true
        (Rr_map.mem Nsec rrmap)
    ) signed

let test_sign_zone_all_rrsigs_verify () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let zsk_pk = Dnssec.priv_to_pub zsk in
  let ksk_pk = Dnssec.priv_to_pub ksk in
  let ksk_dk = Dnssec.priv_to_dnskey
      ~flags:Dnskey.F.(add `Secure_entry_point (singleton `Zone)) ksk
  in
  let ksk_tag = Dnskey.key_tag ksk_dk in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  Domain_name.Map.iter (fun name rrmap ->
      match Rr_map.find Rr_map.Rrsig rrmap with
      | None -> ()
      | Some (_ttl, rrsigs) ->
        Rr_map.Rrsig_set.iter (fun rrsig ->
            let pk = if rrsig.Rrsig.key_tag = ksk_tag then ksk_pk else zsk_pk in
            match Rr_map.of_int rrsig.Rrsig.type_covered with
            | Error _ -> ()
            | Ok (Rr_map.K k) ->
              match Rr_map.find k rrmap with
              | None -> ()
              | Some v ->
                match Dnssec.verify now pk name rrsig k v with
                | Ok _ -> ()
                | Error (`Msg msg) ->
                  Alcotest.failf "verify failed for %a type %d: %s"
                    Domain_name.pp name rrsig.Rrsig.type_covered msg
                | Error (`Extended e) ->
                  Alcotest.failf "verify failed for %a type %d: %a"
                    Domain_name.pp name rrsig.Rrsig.type_covered
                    Extended_error.pp e
          ) rrsigs
    ) signed

let sign_verify_tests = [
  "ED25519 sign/verify A record", `Quick, test_ed25519_a_record;
  "P256 sign/verify A record", `Quick, test_p256_a_record;
  "RSA sign/verify A record", `Quick, test_rsa_a_record;
  "ED25519 sign/verify AAAA record", `Quick, test_ed25519_aaaa_record;
  "ED25519 sign/verify NS record", `Quick, test_ed25519_ns_record;
  "ED25519 sign/verify SOA record", `Quick, test_ed25519_soa_record;
  "ED25519 sign/verify TXT record", `Quick, test_ed25519_txt_record;
  "ED25519 sign/verify MX record", `Quick, test_ed25519_mx_record;
  "ED25519 sign/verify DNSKEY record", `Quick, test_ed25519_dnskey_record;
  "wrong key fails verification", `Quick, test_wrong_key_fails;
  "expired signature rejected", `Quick, test_expired_signature;
  "not-yet-valid signature rejected", `Quick, test_not_yet_valid_signature;
  "key_tag matches", `Quick, test_key_tag_matches;
  "DS generation and validation", `Quick, test_ds_generation;
  "multiple algorithms", `Quick, test_multiple_algorithms;
  "SOA original_ttl", `Quick, test_soa_original_ttl;
  "A original_ttl", `Quick, test_a_original_ttl;
  "priv_to_pub roundtrip", `Quick, test_priv_to_pub;
  "priv_to_dnskey roundtrip all algos", `Quick, test_priv_to_dnskey_roundtrip;
]

let sign_rrsets_tests = [
  "sign_rrsets basic", `Quick, test_sign_rrsets_basic;
  "sign_rrsets no RRSIG signing", `Quick, test_sign_rrsets_no_rrsig_signing;
  "sign_rrsets KSK signs DNSKEY", `Quick, test_sign_rrsets_ksk_signs_dnskey;
  "sign_rrsets delegation", `Quick, test_sign_rrsets_delegation;
]

let nsec_chain_tests = [
  "NSEC chain basic", `Quick, test_nsec_chain_basic;
  "NSEC chain wraps", `Quick, test_nsec_chain_wraps;
  "NSEC bitmap includes RRSIG+NSEC", `Quick, test_nsec_bitmap_includes_rrsig_nsec;
  "NSEC bitmap types", `Quick, test_nsec_bitmap_types;
]

let sign_zone_tests = [
  "sign_zone complete", `Quick, test_sign_zone_complete;
  "sign_zone DNSKEY has both keys", `Quick, test_sign_zone_dnskey_has_both_keys;
  "sign_zone NSEC chain complete", `Quick, test_sign_zone_nsec_chain_complete;
  "sign_zone all RRSIGs verify", `Quick, test_sign_zone_all_rrsigs_verify;
]

let dnskey_roundtrip_tests = [
  "ED25519 DNSKEY roundtrip", `Quick, test_dnskey_roundtrip_ed25519;
  "P256 DNSKEY roundtrip", `Quick, test_dnskey_roundtrip_p256;
  "RSA DNSKEY roundtrip", `Quick, test_dnskey_roundtrip_rsa;
]

(* === Phase 5: Server integration tests === *)

let make_signed_trie () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  let trie = Dns_trie.insert_map signed Dns_trie.empty in
  trie

let make_server trie =
  Dns_server.create trie Mirage_crypto_rng.generate

let test_server_answer_includes_rrsig () =
  let trie = make_signed_trie () in
  let server = make_server trie in
  let name = dn "www.example.com" in
  match Dns_server.handle_question server (name, `K (Rr_map.K Rr_map.A)) with
  | Error (rcode, _) -> Alcotest.failf "query failed: %a" Rcode.pp rcode
  | Ok (_flags, (answer, _authority), _additional) ->
    (* Answer should contain A record *)
    (match Name_rr_map.find name Rr_map.A answer with
     | None -> Alcotest.fail "no A record in answer"
     | Some _ -> ());
    (* Answer should contain RRSIG covering A *)
    match Name_rr_map.find name Rr_map.Rrsig answer with
    | None -> Alcotest.fail "no RRSIG in answer"
    | Some (_ttl, rrsigs) ->
      let a_rrsigs = Rr_map.Rrsig_set.filter
          (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.A) rrsigs
      in
      Alcotest.(check bool) "RRSIG covering A exists" true
        (not (Rr_map.Rrsig_set.is_empty a_rrsigs))

let test_server_dnskey_includes_rrsig () =
  let trie = make_signed_trie () in
  let server = make_server trie in
  match Dns_server.handle_question server (example_zone, `K (Rr_map.K Rr_map.Dnskey)) with
  | Error (rcode, _) -> Alcotest.failf "query failed: %a" Rcode.pp rcode
  | Ok (_flags, (answer, _authority), _additional) ->
    (* Answer should have DNSKEY *)
    (match Name_rr_map.find example_zone Rr_map.Dnskey answer with
     | None -> Alcotest.fail "no DNSKEY in answer"
     | Some _ -> ());
    (* Answer should have RRSIG covering DNSKEY *)
    match Name_rr_map.find example_zone Rr_map.Rrsig answer with
    | None -> Alcotest.fail "no RRSIG in answer for DNSKEY"
    | Some (_ttl, rrsigs) ->
      let dk_rrsigs = Rr_map.Rrsig_set.filter
          (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Dnskey) rrsigs
      in
      Alcotest.(check bool) "RRSIG covering DNSKEY exists" true
        (not (Rr_map.Rrsig_set.is_empty dk_rrsigs))

let test_server_nxdomain_includes_nsec () =
  let trie = make_signed_trie () in
  let server = make_server trie in
  let name = dn "nonexistent.example.com" in
  match Dns_server.handle_question server (name, `K (Rr_map.K Rr_map.A)) with
  | Ok _ -> Alcotest.fail "expected NXDOMAIN"
  | Error (rcode, answer_opt) ->
    Alcotest.(check bool) "NXDOMAIN" true (rcode = Rcode.NXDomain);
    match answer_opt with
    | None -> Alcotest.fail "expected authority section"
    | Some (_answer, authority) ->
      (* Authority should have SOA *)
      (match Name_rr_map.find example_zone Rr_map.Soa authority with
       | None -> Alcotest.fail "no SOA in authority"
       | Some _ -> ());
      (* Authority should have SOA RRSIG *)
      let has_soa_rrsig = match Name_rr_map.find example_zone Rr_map.Rrsig authority with
        | None -> false
        | Some (_ttl, rrsigs) ->
          Rr_map.Rrsig_set.exists
            (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Soa) rrsigs
      in
      Alcotest.(check bool) "SOA RRSIG in authority" true has_soa_rrsig;
      (* Authority should have at least one NSEC record *)
      let has_nsec = Domain_name.Map.exists (fun _name rrmap ->
          Rr_map.mem Nsec rrmap
        ) authority
      in
      Alcotest.(check bool) "NSEC in authority" true has_nsec

let test_server_nodata_includes_nsec () =
  let trie = make_signed_trie () in
  let server = make_server trie in
  (* www.example.com has A but not AAAA - should get NODATA *)
  let name = dn "www.example.com" in
  match Dns_server.handle_question server (name, `K (Rr_map.K Rr_map.Aaaa)) with
  | Error (rcode, _) -> Alcotest.failf "unexpected error: %a" Rcode.pp rcode
  | Ok (_flags, (answer, authority), _additional) ->
    (* Answer should be empty *)
    Alcotest.(check bool) "empty answer" true (Name_rr_map.equal answer Name_rr_map.empty);
    (* Authority should have SOA *)
    (match Name_rr_map.find example_zone Rr_map.Soa authority with
     | None -> Alcotest.fail "no SOA in authority"
     | Some _ -> ());
    (* Authority should have SOA RRSIG *)
    let has_soa_rrsig = match Name_rr_map.find example_zone Rr_map.Rrsig authority with
      | None -> false
      | Some (_ttl, rrsigs) ->
        Rr_map.Rrsig_set.exists
          (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Soa) rrsigs
    in
    Alcotest.(check bool) "SOA RRSIG in authority" true has_soa_rrsig;
    (* Authority should have NSEC at the queried name *)
    match Name_rr_map.find name Rr_map.Nsec authority with
    | None -> Alcotest.fail "no NSEC in authority for queried name"
    | Some _ -> ()

let test_server_axfr_includes_dnssec () =
  let trie = make_signed_trie () in
  let server = Dns_server.create ~unauthenticated_zone_transfer:true
      trie Mirage_crypto_rng.generate
  in
  match Dns_server.handle_axfr_request server `Tcp None (example_zone, `Axfr) with
  | Error rcode -> Alcotest.failf "AXFR failed: %a" Rcode.pp rcode
  | Ok (_soa, entries) ->
    (* AXFR should include RRSIG records *)
    let has_rrsig = Domain_name.Map.exists (fun _name rrmap ->
        Rr_map.mem Rrsig rrmap
      ) entries
    in
    Alcotest.(check bool) "AXFR includes RRSIG" true has_rrsig;
    (* AXFR should include NSEC records *)
    let has_nsec = Domain_name.Map.exists (fun _name rrmap ->
        Rr_map.mem Nsec rrmap
      ) entries
    in
    Alcotest.(check bool) "AXFR includes NSEC" true has_nsec

let test_server_nxdomain_wildcard_nsec () =
  let trie = make_signed_trie () in
  let server = make_server trie in
  let name = dn "nonexistent.example.com" in
  match Dns_server.handle_question server (name, `K (Rr_map.K Rr_map.A)) with
  | Ok _ -> Alcotest.fail "expected NXDOMAIN"
  | Error (rcode, answer_opt) ->
    Alcotest.(check bool) "NXDOMAIN" true (rcode = Rcode.NXDomain);
    match answer_opt with
    | None -> Alcotest.fail "expected authority section"
    | Some (_answer, authority) ->
      (* Count distinct NSEC owner names in authority *)
      let nsec_owners = Domain_name.Map.fold (fun name rrmap acc ->
          if Rr_map.mem Nsec rrmap then Domain_name.Set.add name acc else acc
        ) authority Domain_name.Set.empty
      in
      (* RFC 4035 §3.1.3.2: need NSEC covering QNAME + NSEC for wildcard *)
      Alcotest.(check bool) "at least one NSEC for denial" true
        (Domain_name.Set.cardinal nsec_owners >= 1);
      (* Check that wildcard is covered: find NSEC whose range includes *.example.com *)
      let wc = dn "*.example.com" in
      let wildcard_covered = Domain_name.Map.exists (fun _owner rrmap ->
          match Rr_map.find Rr_map.Nsec rrmap with
          | None -> false
          | Some (_ttl, nsec) ->
            let owner_raw = _owner in
            let cmp_owner = Domain_name.compare owner_raw wc in
            let cmp_next = Domain_name.compare wc nsec.Nsec.next_domain in
            let wraps = Domain_name.compare nsec.Nsec.next_domain owner_raw <= 0 in
            if wraps then cmp_owner < 0 || cmp_next < 0
            else cmp_owner < 0 && cmp_next < 0
        ) authority
      in
      Alcotest.(check bool) "wildcard non-existence covered by NSEC" true wildcard_covered

let server_dnssec_tests = [
  "answer includes RRSIG", `Quick, test_server_answer_includes_rrsig;
  "DNSKEY query includes RRSIG", `Quick, test_server_dnskey_includes_rrsig;
  "NXDOMAIN includes NSEC", `Quick, test_server_nxdomain_includes_nsec;
  "NXDOMAIN includes wildcard NSEC", `Quick, test_server_nxdomain_wildcard_nsec;
  "NODATA includes NSEC", `Quick, test_server_nodata_includes_nsec;
  "AXFR includes DNSSEC records", `Quick, test_server_axfr_includes_dnssec;
]

(* === Phase 6: Re-signing on dynamic update tests === *)

let update_key = Some (dn "mykey._update.example.com")

let test_update_re_signs_zone () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  let trie = Dns_trie.insert_map signed Dns_trie.empty in
  (* Re-signing uses ZSK only (KSK is offline) *)
  let sign = Dnssec.make_signer ~zsk ~inception ~expiration () in
  let server = Dns_server.create ~sign trie Mirage_crypto_rng.generate in
  (* Apply update: add a new A record for new.example.com *)
  let new_name = Domain_name.host_exn (dn "new.example.com") in
  let update =
    (Domain_name.Map.empty,
     Domain_name.Map.singleton (Domain_name.raw new_name)
       [ Packet.Update.Add Rr_map.(B (A,
           (300l, Ipaddr.V4.Set.singleton (Ipaddr.V4.of_string_exn "192.0.2.99")))) ])
  in
  match Dns_server.handle_update server `Tcp update_key
          (example_zone, `K (Rr_map.K Rr_map.Soa)) update with
  | Error rcode -> Alcotest.failf "update failed: %a" Rcode.pp rcode
  | Ok (new_trie, _zones) ->
    (* The new record should exist *)
    (match Dns_trie.lookup (Domain_name.raw new_name) Rr_map.A new_trie with
     | Error _ -> Alcotest.fail "new A record not found after update"
     | Ok _ -> ());
    (* The new record should have RRSIG *)
    (match Dns_trie.lookup (Domain_name.raw new_name) Rr_map.Rrsig new_trie with
     | Error _ -> Alcotest.fail "no RRSIG for new record after update"
     | Ok (_ttl, rrsigs) ->
       let a_rrsigs = Rr_map.Rrsig_set.filter
           (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.A) rrsigs
       in
       Alcotest.(check bool) "RRSIG covering new A" true
         (not (Rr_map.Rrsig_set.is_empty a_rrsigs)));
    (* The new record should have NSEC *)
    (match Dns_trie.lookup (Domain_name.raw new_name) Rr_map.Nsec new_trie with
     | Error _ -> Alcotest.fail "no NSEC for new record after update"
     | Ok _ -> ());
    (* Existing records should still have RRSIG *)
    let www = dn "www.example.com" in
    (match Dns_trie.lookup www Rr_map.Rrsig new_trie with
     | Error _ -> Alcotest.fail "www.example.com lost RRSIG after update"
     | Ok _ -> ())

let test_update_soa_rrsig_refreshed () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  let trie = Dns_trie.insert_map signed Dns_trie.empty in
  (* Re-signing uses ZSK only (KSK is offline) *)
  let sign = Dnssec.make_signer ~zsk ~inception ~expiration () in
  let server = Dns_server.create ~sign trie Mirage_crypto_rng.generate in
  (* Apply update: add a TXT record *)
  let update =
    (Domain_name.Map.empty,
     Domain_name.Map.singleton example_zone
       [ Packet.Update.Add Rr_map.(B (Txt,
           (300l, Txt_set.singleton "test=1"))) ])
  in
  match Dns_server.handle_update server `Tcp update_key
          (example_zone, `K (Rr_map.K Rr_map.Soa)) update with
  | Error rcode -> Alcotest.failf "update failed: %a" Rcode.pp rcode
  | Ok (new_trie, _zones) ->
    (* SOA should have RRSIG *)
    (match Dns_trie.lookup example_zone Rr_map.Rrsig new_trie with
     | Error _ -> Alcotest.fail "no RRSIG at apex after update"
     | Ok (_ttl, rrsigs) ->
       let soa_rrsigs = Rr_map.Rrsig_set.filter
           (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Soa) rrsigs
       in
       Alcotest.(check bool) "SOA RRSIG exists after update" true
         (not (Rr_map.Rrsig_set.is_empty soa_rrsigs)));
    (* DNSKEY should still have RRSIG *)
    (match Dns_trie.lookup example_zone Rr_map.Rrsig new_trie with
     | Error _ -> Alcotest.fail "no RRSIG at apex"
     | Ok (_ttl, rrsigs) ->
       let dk_rrsigs = Rr_map.Rrsig_set.filter
           (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Dnskey) rrsigs
       in
       Alcotest.(check bool) "DNSKEY RRSIG after update" true
         (not (Rr_map.Rrsig_set.is_empty dk_rrsigs)))

let test_update_without_sign_no_rrsig () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  let trie = Dns_trie.insert_map signed Dns_trie.empty in
  (* Create server WITHOUT sign callback *)
  let server = Dns_server.create trie Mirage_crypto_rng.generate in
  let new_name = Domain_name.host_exn (dn "new2.example.com") in
  let update =
    (Domain_name.Map.empty,
     Domain_name.Map.singleton (Domain_name.raw new_name)
       [ Packet.Update.Add Rr_map.(B (A,
           (300l, Ipaddr.V4.Set.singleton (Ipaddr.V4.of_string_exn "192.0.2.88")))) ])
  in
  match Dns_server.handle_update server `Tcp update_key
          (example_zone, `K (Rr_map.K Rr_map.Soa)) update with
  | Error rcode -> Alcotest.failf "update failed: %a" Rcode.pp rcode
  | Ok (new_trie, _zones) ->
    (* New record exists but has no RRSIG (no sign callback) *)
    (match Dns_trie.lookup (Domain_name.raw new_name) Rr_map.A new_trie with
     | Error _ -> Alcotest.fail "new A record not found"
     | Ok _ -> ());
    (match Dns_trie.lookup (Domain_name.raw new_name) Rr_map.Rrsig new_trie with
     | Error _ -> () (* expected: no RRSIG *)
     | Ok _ -> Alcotest.fail "unexpected RRSIG without sign callback")

let test_update_preserves_dnskey_rrsig () =
  let zsk = gen_ed25519 () in
  let ksk = gen_ed25519 () in
  let ksk_dnskey = Dnssec.priv_to_dnskey
      ~flags:Dnskey.F.(add `Secure_entry_point (singleton `Zone)) ksk in
  let ksk_key_tag = Dnskey.key_tag ksk_dnskey in
  let (soa, zone_entries) = make_zone () in
  let signed = Dnssec.sign_zone zsk ~ksk
      ~inception ~expiration example_zone soa zone_entries
  in
  let trie = Dns_trie.insert_map signed Dns_trie.empty in
  (* Re-signing with ZSK only — KSK is offline *)
  let sign = Dnssec.make_signer ~zsk ~inception ~expiration () in
  let server = Dns_server.create ~sign trie Mirage_crypto_rng.generate in
  let update =
    (Domain_name.Map.empty,
     Domain_name.Map.singleton example_zone
       [ Packet.Update.Add Rr_map.(B (Txt,
           (300l, Txt_set.singleton "offline-ksk-test"))) ])
  in
  match Dns_server.handle_update server `Tcp update_key
          (example_zone, `K (Rr_map.K Rr_map.Soa)) update with
  | Error rcode -> Alcotest.failf "update failed: %a" Rcode.pp rcode
  | Ok (new_trie, _zones) ->
    (* DNSKEY RRSIG must still exist and be signed by KSK key tag *)
    (match Dns_trie.lookup example_zone Rr_map.Rrsig new_trie with
     | Error _ -> Alcotest.fail "no RRSIG at apex after update"
     | Ok (_ttl, rrsigs) ->
       let dk_rrsigs = Rr_map.Rrsig_set.filter
           (fun rr -> rr.Rrsig.type_covered = Rr_map.to_int Rr_map.Dnskey) rrsigs
       in
       Alcotest.(check bool) "DNSKEY RRSIG preserved" true
         (not (Rr_map.Rrsig_set.is_empty dk_rrsigs));
       Rr_map.Rrsig_set.iter (fun rrsig ->
           Alcotest.(check int) "DNSKEY RRSIG signed by KSK"
             ksk_key_tag rrsig.Rrsig.key_tag
         ) dk_rrsigs);
    (* DNSKEY records must still exist *)
    (match Dns_trie.lookup example_zone Rr_map.Dnskey new_trie with
     | Error _ -> Alcotest.fail "DNSKEY records lost after update"
     | Ok (_ttl, dnskeys) ->
       Alcotest.(check int) "still 2 DNSKEY records" 2
         (Rr_map.Dnskey_set.cardinal dnskeys))

let resign_tests = [
  "update re-signs zone", `Quick, test_update_re_signs_zone;
  "update refreshes SOA RRSIG", `Quick, test_update_soa_rrsig_refreshed;
  "update without sign has no RRSIG", `Quick, test_update_without_sign_no_rrsig;
  "update preserves DNSKEY RRSIG (offline KSK)", `Quick, test_update_preserves_dnskey_rrsig;
]

let () =
  Mirage_crypto_rng_unix.use_default ();
  Printexc.record_backtrace true;
  Logs.set_reporter (Logs_fmt.reporter ());
  Logs.set_level ~all:true (Some Logs.Debug);
  Alcotest.run "DNSSEC signing tests" [
    "sign and verify", sign_verify_tests;
    "sign_rrsets", sign_rrsets_tests;
    "NSEC chain", nsec_chain_tests;
    "sign_zone", sign_zone_tests;
    "DNSKEY roundtrip", dnskey_roundtrip_tests;
    "server DNSSEC", server_dnssec_tests;
    "re-sign on update", resign_tests;
  ]
