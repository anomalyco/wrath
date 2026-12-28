//! End-to-end tests of the routine and scene screens through the same messages a press sends:
//! what the sentence reader understands and refuses, how its questions are answered, what is
//! saved, and what the hub's answers do to the list.

use rune::TextEdit;
use serde_json::{Value, json};

use crate::devices::format::TempUnit;
use crate::protocol::{
    Causality, Event, EventKind, FLOW_MANAGEMENT_PATH, FLOW_UPSERT_REQUEST_SCHEMA,
    FLOW_UPSERT_RESPONSE_SCHEMA, Origin, Provenance, ThingId,
};
use crate::routine_edit::{FlowReqId, RoutineMsg};
use crate::routine_model::{DeviceChange, TriggerSubject};
use crate::state::{
    ActionKind, SessionState, Effect, Msg, RoutineAction, RoutineCondition, SceneSummary,
    State, TriggerKind, update,
};

fn connected() -> State {
    State {
        connection: SessionState::Connected {
            hub_info: None,
            bus_id: "bus-1".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        },
        ..State::default()
    }
}

fn hub_event(schema: &str, payload: Value) -> Event {
    // Every answer is its own event: the app drops an event id it has already seen.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Event {
        id: format!("0196a1ee-0000-7000-8000-{n:012x}"),
        thing_id: ThingId {
            id: "0196a100-0000-7000-8000-0000000000f1".to_owned(),
            generation: 1,
        },
        path: FLOW_MANAGEMENT_PATH.to_owned(),
        schema: schema.to_owned(),
        timestamp: "2026-12-01T19:00:00Z".to_owned(),
        payload,
        kind: EventKind::Response {
            correlation_id: "0196a1ee-0000-7000-8000-0000000000c1".to_owned(),
        },
        causality: Causality {
            trace_id: "0196a1dd-0000-7000-8000-0000000000f1".to_owned(),
            caused_by: None,
            hop_count: 16,
            visited_buses: vec!["wrath-local".to_owned()],
        },
        provenance: Provenance {
            origin: Origin::Adapter,
            tainted_by_external: false,
            llm_derived: false,
        },
        emitter: "/adapters/flow".to_owned(),
        idempotency_key: None,
    }
}

fn hub_answer(schema: &str, payload: Value) -> Msg {
    Msg::EventReceived(Box::new(hub_event(schema, payload)))
}

fn tracked_answer(req_id: FlowReqId, schema: &str, payload: Value) -> Msg {
    Msg::ManagementAnswered {
        req_id,
        outcome: Box::new(hub_event(schema, payload)),
    }
}

fn propose(s: &mut State, sentence: &str) {
    s.routine_builder.prompt = TextEdit::new(sentence);
    let _ = update(s, Msg::SubmitRoutinePrompt);
}

/// A saved routine without the name the app stores beside it.
fn without_name(spec: &Value) -> Value {
    let mut spec = spec.clone();
    if let Some(fields) = spec.as_object_mut() {
        fields.remove("name");
    }
    spec
}

fn upsert_req(effects: &[Effect]) -> (FlowReqId, Value) {
    match effects {
        [Effect::SendManagementRequest { body, req_id: Some(req_id) }] => {
            assert_eq!(body.schema, FLOW_UPSERT_REQUEST_SCHEMA);
            (*req_id, body.payload["spec"].clone())
        }
        other => panic!("expected one tracked upsert, got {other:?}"),
    }
}

fn upsert_spec(effects: &[Effect]) -> Value {
    upsert_req(effects).1
}

#[test]
fn a_locked_door_condition_is_read_and_saved_as_a_check_on_the_lock() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(
        &mut s,
        "When motion is detected in Studio, turn on Studio Desk Lamp only if Front Lock is locked",
    );
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    assert_eq!(proposal.candidate.conditions.len(), 1);
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec.trigger_kind, TriggerKind::Motion);
    assert_eq!(s.routine_builder.spec.conditions[0].label(), "Entry Front Lock is locked");
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(
        spec["conditions"],
        json!([{
            "kind": "state",
            "path": "/home/entry/front-lock",
            "schema": "lock@1",
            "predicate": { "op": "field_equals", "pointer": "locked", "value": true }
        }])
    );
    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.conditions, s.flows.iter().find(|f| f.id == spec["id"].as_str().unwrap()).and_then(|f| f.spec.clone()).unwrap().conditions);
}

#[test]
fn daytime_and_dark_are_checked_by_the_hub_from_the_sun() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(
        &mut s,
        "When motion is detected in Studio, turn on Studio Desk Lamp only if it's daytime",
    );
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec.conditions, vec![RoutineCondition::Daytime]);
    let _ = update(&mut s, Msg::AddRoutineCondition(RoutineCondition::AfterSunset));
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(
        spec["conditions"],
        json!([{ "kind": "sun", "daytime": true }, { "kind": "sun", "daytime": false }])
    );
    assert_eq!(spec["filter_predicates"].as_array().map(Vec::len), Some(1));
}

#[test]
fn a_weekday_sunrise_with_a_daytime_check_and_a_scene_saves_and_reads_back_unchanged() {
    let mut s = State {
        scenes: evening_scene(),
        ..connected()
    };
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::SetRoutineTriggerKind(TriggerKind::Sunrise));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::SetDays(crate::routine_model::WEEKDAYS)));
    let _ = update(&mut s, Msg::AddRoutineCondition(RoutineCondition::Daytime));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::AddScene("scene-evening".to_owned())));
    let draft = s.routine_builder.spec.clone();
    assert_eq!(draft.trigger_summary(), "At sunrise on weekdays");

    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["trigger_route"]["filter"]["schema"]["value"], json!("sun.transition@1"));
    assert_eq!(spec["filter_predicates"][1]["op"], json!("day_of_week"));
    assert_eq!(spec["filter_predicates"][1]["days"], json!(["mon", "tue", "wed", "thu", "fri"]));
    assert_eq!(spec["conditions"], json!([{ "kind": "sun", "daytime": true }]));
    let steps = spec["transform"]["steps"].as_array().expect("script");
    assert_eq!(
        steps.last(),
        Some(&json!({ "kind": "activate_scene", "scene_id": "scene-evening", "deadline_ms": 5000 }))
    );

    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.days, crate::routine_model::WEEKDAYS);
    assert_eq!(read.conditions, draft.conditions);
    let last = read.actions().last().cloned().expect("an action");
    assert_eq!(last.kind, ActionKind::Scene);
    assert_eq!(last.target_path.as_deref(), Some("scene-evening"));
    let again = crate::routine_wire::compile(&s, &read, spec["id"].as_str().unwrap_or(""), true)
        .expect("compiles");
    assert_eq!(again, without_name(&spec), "a read routine saves back unchanged");
}

#[test]
fn an_ambiguous_time_has_tappable_answers() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "Turn on Studio Desk Lamp at 7");
    let proposal = s.routine_proposal.clone().expect("proposal");
    let labels: Vec<&str> = proposal.questions[0].choices.iter().map(|(l, _)| l.as_str()).collect();
    assert_eq!(labels, vec!["7:00 AM", "7:00 PM"]);
    let _ = update(
        &mut s,
        Msg::Routine(RoutineMsg::AnswerQuestion {
            question: 0,
            choice: Some(1),
        }),
    );
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec.trigger_kind, TriggerKind::TimeOfDay);
    assert_eq!(s.routine_builder.spec.time_hour, 19);
}

#[test]
fn a_sentence_that_is_not_understood_says_so_and_cannot_be_applied() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let draft = s.routine_builder.spec.clone();
    propose(&mut s, "make it cosy");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(!proposal.understood);
    let reason = crate::routine_edit::apply_blocker(&proposal, &draft).expect("blocked");
    assert!(reason.starts_with("I couldn't turn that into a routine."));
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    assert_eq!(s.routine_builder.spec, draft);
    assert!(s.routine_proposal.is_some(), "the card stays to explain itself");
}

#[test]
fn deleting_a_routine_takes_two_presses() {
    let mut s = State::default();
    let before = s.flows.len();
    let _ = update(&mut s, Msg::EditRoutine("flow-studio-motion".to_owned()));
    let _ = update(&mut s, Msg::DeleteRoutine("flow-studio-motion".to_owned()));
    assert_eq!(s.flows.len(), before, "one press removes nothing");
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmDelete));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::CancelDelete));
    let _ = update(&mut s, Msg::DeleteRoutine("flow-studio-motion".to_owned()));
    assert_eq!(s.flows.len(), before, "a cancelled delete removes nothing");
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmDelete));
    let _ = update(&mut s, Msg::DeleteRoutine("flow-studio-motion".to_owned()));
    assert_eq!(s.flows.len(), before - 1);
}

#[test]
fn a_new_routine_the_hub_refuses_leaves_no_row_behind() {
    let mut s = connected();
    let before: Vec<String> = s.flows.iter().map(|f| f.id.clone()).collect();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let (req_id, spec) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    let id = spec["id"].as_str().expect("id").to_owned();
    assert!(s.flows.iter().any(|f| f.id == id), "shown while the hub decides");

    let _ = update(
        &mut s,
        tracked_answer(
            req_id,
            FLOW_UPSERT_RESPONSE_SCHEMA,
            json!({ "ok": false, "id": id, "replaced": false, "active_flows": 0, "error": "denied" }),
        ),
    );
    let after: Vec<String> = s.flows.iter().map(|f| f.id.clone()).collect();
    assert_eq!(after, before);
    assert_eq!(
        s.routines_status.as_deref(),
        Some("The hub didn't accept the new routine, so it wasn't added.")
    );
}

#[test]
fn saving_a_renamed_scene_never_recaptures_without_the_explicit_update() {
    let mut s = connected();
    s.scenes = vec![SceneSummary {
        id: "scene-evening".to_owned(),
        name: "Evening".to_owned(),
        entries: 1,
        captured_at: None,
        raw: json!({ "id": "scene-evening", "name": "Evening", "entries": [
            { "target_path": "/home/living/ceiling", "schema": "brightness@1", "payload": { "level": 0.3 } }
        ]}),
    }];
    let _ = update(&mut s, Msg::InspectScene("scene-evening".to_owned()));
    s.scene_name = TextEdit::new("Evening glow");
    assert!(update(&mut s, Msg::SaveSceneEdits).is_empty(), "an unconfirmed update sends nothing");
    assert!(
        s.routines_status
            .as_deref()
            .is_some_and(|m| m.contains("Confirm the update first"))
    );
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmRecapture));
    let effects = update(&mut s, Msg::SaveSceneEdits);
    assert_eq!(effects.len(), 1, "only the confirmed update re-captures");
    let Effect::SendManagementRequest { body, .. } = &effects[0] else {
        panic!("expected a capture");
    };
    assert_eq!(body.payload["name"], json!("Evening"), "an update keeps the scene's name");
    assert_eq!(body.payload["entries"], s.scenes[0].raw["entries"]);
    assert!(body.payload.get("target").is_none());
}

#[test]
fn the_missing_device_sentence_names_the_action() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(
        &mut s,
        Msg::AddRoutineAction(RoutineAction::new(ActionKind::Light, "Porch Light")),
    );
    assert_eq!(
        crate::routine_wire::save_blocker(&s, &s.routine_builder.spec).as_deref(),
        Some("Choose a device for action 2. Porch Light isn't a device on your hub.")
    );
}

#[test]
fn a_door_trigger_with_a_wait_saves_as_a_hold_and_a_script_and_reads_back() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(
        &mut s,
        Msg::Routine(RoutineMsg::SetSubject(TriggerSubject {
            path: "/home/entry/front-door".to_owned(),
            label: "Entry Front Door".to_owned(),
            change: DeviceChange::Opens,
        })),
    );
    let _ = update(
        &mut s,
        Msg::AddRoutineCondition(RoutineCondition::TimeWindow {
            from_hour: 19,
            from_minute: 0,
            to_hour: 6,
            to_minute: 0,
        }),
    );
    let _ = update(&mut s, Msg::AddRoutineAction(RoutineAction::wait(300)));
    let mut off = RoutineAction::at_path(ActionKind::Light, "Studio Desk Lamp", "/home/studio/desk-lamp");
    off.turn_on = false;
    let _ = update(&mut s, Msg::AddRoutineAction(off));
    let draft = s.routine_builder.spec.clone();

    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["trigger_route"]["filter"]["schema"]["value"], json!("contact@1"));
    assert_eq!(spec["trigger_route"]["filter"]["include_retained"], json!(false));
    assert_eq!(spec["filter_predicates"], json!([]));
    let pipeline = &spec["transform"];
    assert_eq!(pipeline["kind"], json!("pipeline"));
    assert_eq!(pipeline["steps"][0]["kind"], json!("hold"));
    assert_eq!(pipeline["steps"][0]["retrigger"], json!(false));
    assert_eq!(pipeline["steps"][0]["predicate"]["op"], json!("any"), "the door opening alone");
    assert_eq!(spec["conditions"][0]["kind"], json!("time"), "the window is the hub's check");
    assert_eq!(pipeline["steps"][1]["steps"][1], json!({ "kind": "delay", "ms": 300_000 }));
    assert_eq!(spec["emit_actions"].as_array().map(Vec::len), Some(1));

    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.subject, draft.subject);
    assert_eq!(read.conditions, draft.conditions);
    assert_eq!(read.action_count(), 3);
    assert_eq!(read.actions()[1].kind, ActionKind::Wait);
    let again = crate::routine_wire::compile(&s, &read, spec["id"].as_str().unwrap_or(""), true)
        .expect("compiles");
    assert_eq!(again, without_name(&spec), "a read routine saves back unchanged");
    assert_eq!(
        read.trigger_summary_in(TempUnit::Celsius),
        "Entry Front Door opens"
    );
}

#[test]
fn sunrise_with_an_offset_waits_after_the_crossing() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::SetRoutineTriggerKind(TriggerKind::Sunrise));
    let _ = update(&mut s, Msg::StepRoutineSunsetOffset(15));
    let _ = update(&mut s, Msg::StepRoutineSunsetOffset(-15));
    assert_eq!(s.routine_builder.spec.sunset_offset_min, 0);
    let _ = update(&mut s, Msg::StepRoutineSunsetOffset(30));
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(
        spec["filter_predicates"][0],
        json!({ "op": "field_equals", "pointer": "transition", "value": "sunrise" })
    );
    assert_eq!(spec["transform"]["steps"][0], json!({ "kind": "delay", "ms": 1_800_000 }));
    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.trigger_kind, TriggerKind::Sunrise);
    assert_eq!(read.sunset_offset_min, 30);
}

#[test]
fn minutes_before_sunset_read_the_suns_forecast_and_read_back() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::SetRoutineTriggerKind(TriggerKind::Sunset));
    for _ in 0..12 {
        let _ = update(&mut s, Msg::StepRoutineSunsetOffset(-15));
    }
    assert_eq!(s.routine_builder.spec.sunset_offset_min, -120, "two hours before at most");
    for _ in 0..6 {
        let _ = update(&mut s, Msg::StepRoutineSunsetOffset(15));
    }
    assert_eq!(s.routine_builder.spec.trigger_summary(), "30 min before sunset");
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["trigger_route"]["filter"]["schema"]["value"], json!("sun@1"));
    assert_eq!(spec["filter_predicates"][0]["op"], json!("timestamp_ahead"));
    assert_eq!(spec["filter_predicates"][0]["pointer"], json!("next_setting"));
    assert_eq!(spec["transform"]["kind"], json!("debounce"), "kept from running twice");
    let read = crate::routine_wire::read(&spec).expect("reads back");
    assert_eq!(read.trigger_kind, TriggerKind::Sunset);
    assert_eq!(read.sunset_offset_min, -30);
}

#[test]
fn run_now_asks_the_hub_and_says_what_it_did() {
    let mut s = connected();
    let effects = update(
        &mut s,
        Msg::Routine(RoutineMsg::RunNow("flow-front-door-night".to_owned())),
    );
    let req_id = match effects.as_slice() {
        [Effect::SendManagementRequest { body, req_id: Some(req_id) }] => {
            assert_eq!(body.path, FLOW_MANAGEMENT_PATH);
            assert_eq!(body.schema, crate::routine_edit::FLOW_RUN_REQUEST_SCHEMA);
            assert_eq!(
                body.payload,
                json!({ "id": "flow-front-door-night", "check_conditions": false })
            );
            *req_id
        }
        other => panic!("expected one run request, got {other:?}"),
    };
    let _ = update(
        &mut s,
        tracked_answer(
            req_id,
            crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": "flow-front-door-night", "ran": true }),
        ),
    );
    assert_eq!(
        s.routine_ui.last_run().map(|n| n.message.as_str()),
        Some("Running now. Actions after a wait follow when the wait is over.")
    );

    // Asked to respect its conditions, the hub may decline, and the row says which one.
    let effects = update(
        &mut s,
        Msg::Routine(RoutineMsg::RunNowIfConditions("flow-front-door-night".to_owned())),
    );
    let [Effect::SendManagementRequest { body, req_id: Some(req_id) }] = effects.as_slice() else {
        panic!("expected one run request");
    };
    assert_eq!(body.payload["check_conditions"], json!(true));
    let mut answer = tracked_answer(
        *req_id,
        crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA,
        json!({
            "ok": true,
            "id": "flow-front-door-night",
            "ran": false,
            "not_run": { "reason": "condition_not_met", "condition": 0 }
        }),
    );
    if let Msg::ManagementAnswered { outcome, .. } = &mut answer {
        outcome.id = "0196a1ee-0000-7000-8000-0000000000e2".to_owned();
    }
    let _ = update(&mut s, answer);
    assert_eq!(
        s.routine_ui.last_run().map(|n| n.message.as_str()),
        Some("Didn't run: it only runs when the time is between 7:00 PM and 6:00 AM, and right now that isn't so.")
    );
}

#[test]
fn turning_a_routine_off_and_on_says_what_happened() {
    let mut s = State::default();
    let id = s.flows[0].id.clone();
    let name = s.flows[0].name.clone();
    let _ = update(&mut s, Msg::ToggleFlow { flow_id: id.clone() });
    assert_eq!(
        s.routines_status.as_deref(),
        Some(format!("{name} is off. It won't run until you turn it back on.").as_str())
    );
    let _ = update(&mut s, Msg::ToggleFlow { flow_id: id });
    assert_eq!(s.routines_status.as_deref(), Some(format!("{name} is on.").as_str()));
}

#[test]
fn every_sample_routine_can_be_saved_as_it_stands() {
    let s = State::default();
    for flow in &s.flows {
        let spec = flow.spec.as_ref().expect("sample spec");
        assert_eq!(
            crate::routine_wire::save_blocker(&s, spec),
            None,
            "{} can't be saved",
            flow.name
        );
    }
}

#[test]
fn a_scene_is_added_by_reference_and_follows_a_rename() {
    let mut s = State {
        scenes: evening_scene(),
        ..connected()
    };
    let _ = update(&mut s, Msg::OpenNewRoutine);
    let _ = update(&mut s, Msg::Routine(RoutineMsg::AddScene("scene-evening".to_owned())));
    let actions = s.routine_builder.spec.actions();
    let last = &actions[actions.len() - 1];
    assert_eq!(last.kind, ActionKind::Scene);
    assert_eq!(last.target_path.as_deref(), Some("scene-evening"));
    assert_eq!(last.summary(), "Set the scene Evening");

    // Renaming the scene is its own request and leaves its settings alone.
    let _ = update(&mut s, Msg::SelectRoutinesTab(crate::state::RoutinesTab::Scenes));
    let _ = update(&mut s, Msg::InspectScene("scene-evening".to_owned()));
    s.scene_name = TextEdit::new("Evening glow");
    let effects = update(&mut s, Msg::Routine(RoutineMsg::RenameScene));
    match effects.as_slice() {
        [Effect::SendManagementRequest { body, .. }] => {
            assert_eq!(body.schema, crate::routine_edit::SCENE_RENAME_REQUEST_SCHEMA);
            assert_eq!(body.payload, json!({ "id": "scene-evening", "name": "Evening glow" }));
        }
        other => panic!("expected one rename, got {other:?}"),
    }
    let _ = update(
        &mut s,
        hub_answer(
            crate::routine_edit::SCENE_RENAME_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": "scene-evening", "renamed": true, "name": "Evening glow" }),
        ),
    );
    assert_eq!(s.scenes[0].name, "Evening glow");
    let last = s.routine_builder.spec.actions().last().cloned().expect("an action");
    assert_eq!(last.summary(), "Set the scene Evening glow", "the routine follows the rename");
}

fn evening_scene() -> Vec<SceneSummary> {
    vec![SceneSummary {
        id: "scene-evening".to_owned(),
        name: "Evening".to_owned(),
        entries: 2,
        captured_at: None,
        raw: json!({ "id": "scene-evening", "name": "Evening", "entries": [
            { "target_path": "/home/living/ceiling", "schema": "brightness@1", "payload": { "level": 0.3 } },
            { "target_path": "/home/kitchen/pendants", "schema": "switch@1", "payload": { "on": false } }
        ]}),
    }]
}

#[test]
fn activity_leaves_out_the_hubs_own_bookkeeping_and_filters_by_what_it_shows() {
    let mut s = State::default();
    let base = s.events.back().expect("demo activity").clone();
    let mut status = base.clone();
    status.id = "0196a1ee-0000-7000-8000-0000000000a9".to_owned();
    status.path = "/system/integrations/hue".to_owned();
    status.schema = "integration.status@1".to_owned();
    status.kind = EventKind::Fact;
    s.events.push_back(status);
    assert!(
        s.filtered_events()
            .iter()
            .all(|ev| ev.schema != "integration.status@1"),
        "integration status belongs in Settings, not Activity"
    );

    let _ = update(
        &mut s,
        Msg::SetEventFilter(crate::state::EventFilter::Activity),
    );
    let changes = s.filtered_events();
    assert!(!changes.is_empty());
    assert!(changes.iter().all(|ev| matches!(ev.kind, EventKind::Fact)));
    let _ = update(
        &mut s,
        Msg::SetEventFilter(crate::state::EventFilter::Requests),
    );
    assert!(
        s.filtered_events()
            .iter()
            .all(|ev| !matches!(ev.kind, EventKind::Fact) || ev.schema.starts_with("grant."))
    );
}

#[test]
fn the_sentence_reader_understands_days_sun_offsets_scenes_and_colours() {
    let mut s = State {
        scenes: evening_scene(),
        ..connected()
    };
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "Every weekday at 7:00 AM, set the Evening scene");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let spec = s.routine_builder.spec.clone();
    assert_eq!(spec.trigger_summary(), "Weekdays at 7:00 AM");
    assert_eq!(spec.actions()[0].kind, ActionKind::Scene);

    propose(&mut s, "30 minutes before sunset on Saturday and Sunday, turn on Garden Patio Lights");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    assert_eq!(proposal.candidate.sunset_offset_min, -30);
    assert_eq!(proposal.candidate.days, crate::routine_model::WEEKENDS);

    let colour_light = crate::routine_choices::action_targets(&s)
        .into_iter()
        .find(|t| {
            crate::routine_choices::action_choices(&s, t, TempUnit::Celsius)
                .iter()
                .any(|c| c.label == "Blue")
        })
        .expect("a colour light");
    propose(&mut s, &format!("At sunset, set {} to blue", colour_light.label));
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions.is_empty(), "{:?}", proposal.questions);
    let action = proposal.candidate.actions()[0].clone();
    assert_eq!(action.kind, ActionKind::Device);
    assert_eq!(
        action.request,
        crate::routine_choices::colour_request(&s, &colour_light.path, "blue"),
        "the same request Home's colour control sends"
    );
    assert!(crate::routine_wire::save_blocker(&s, &proposal.candidate).is_none());
}

#[test]
fn what_the_hub_cannot_run_is_still_refused_with_a_sentence() {
    let mut s = State::default();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "3 hours before sunrise, turn on Studio Desk Lamp");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(proposal.questions[0].text.contains("up to two hours before sunrise"));
    propose(&mut s, "When motion is detected in Studio on weekends, turn on Studio Desk Lamp");
    let proposal = s.routine_proposal.clone().expect("proposal");
    assert!(
        proposal
            .questions
            .iter()
            .any(|q| q.text.contains("Days of the week only go with a time")),
        "{:?}",
        proposal.questions
    );
}

fn hub_lists(s: &mut State, specs: Vec<Value>) {
    let _ = update(
        s,
        hub_answer(
            crate::protocol::FLOW_LIST_RESPONSE_SCHEMA,
            json!({ "ok": true, "flows": specs }),
        ),
    );
}

#[test]
fn a_routine_from_a_sentence_is_named_from_what_it_does_and_keeps_that_name() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    // The name field is left for the person; what it will be called shows as its placeholder.
    assert_eq!(s.routine_builder.name.text, "");
    assert_eq!(s.routine_builder.spec.suggested_name(s.devices.unit), "Studio desk lamp at sunset");
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["id"], "flow-studio-desk-lamp-at-sunset");
    assert_eq!(s.flows.last().map(|f| f.name.as_str()), Some("Studio desk lamp at sunset"));
    // The hub keeps no name: the list it sends back reads the same name from the id.
    hub_lists(&mut s, vec![spec]);
    assert_eq!(s.flows[0].name, "Studio desk lamp at sunset");
}

#[test]
fn renaming_a_routine_saves_it_under_the_new_name_and_then_retires_the_old_one() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let old = "flow-studio-desk-lamp-at-sunset";
    let (create_req, spec) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    let _ = update(&mut s, upsert_reply(create_req, old, true));
    hub_lists(&mut s, vec![spec]);

    let _ = update(&mut s, Msg::EditRoutine(old.to_owned()));
    assert_eq!(s.routine_builder.name.text, "Studio desk lamp at sunset");
    s.routine_builder.name = TextEdit::new("Desk lamp at dusk");
    let (rename_req, renamed) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(renamed["id"], "flow-desk-lamp-at-dusk");
    assert_eq!(s.flows.len(), 1, "one row while the hub saves it: {:?}", s.flows);
    assert_eq!(s.flows[0].name, "Desk lamp at dusk");

    // Only once the hub has the new one is the old one removed.
    let effects = update(
        &mut s,
        tracked_answer(
            rename_req,
            FLOW_UPSERT_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": "flow-desk-lamp-at-dusk" }),
        ),
    );
    let retire_req = match effects.as_slice() {
        [Effect::SendManagementRequest { body, req_id: Some(req_id) }] => {
            assert_eq!(body.schema, crate::protocol::FLOW_REMOVE_REQUEST_SCHEMA);
            assert_eq!(body.payload["id"], old);
            *req_id
        }
        other => panic!("expected the old routine to be removed, got {other:?}"),
    };
    let _ = update(
        &mut s,
        tracked_answer(
            retire_req,
            crate::protocol::FLOW_REMOVE_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": old }),
        ),
    );
    assert_eq!(s.routines_status.as_deref(), Some("Desk lamp at dusk is saved on your hub."));
    assert_eq!(s.flows.len(), 1);
}

#[test]
fn a_routine_is_saved_with_its_name_as_typed_and_listed_by_it() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    s.routine_builder.name = TextEdit::new("Anna's lamp");
    let spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(spec["id"], "flow-anna-s-lamp");
    assert_eq!(spec["name"], "Anna's lamp");
    hub_lists(&mut s, vec![spec]);
    let row = s.flows.iter().find(|f| f.id == "flow-anna-s-lamp").expect("listed");
    assert_eq!(row.name, "Anna's lamp");
}

#[test]
fn a_rename_the_hub_refuses_puts_the_old_routine_back() {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let (create_req, spec) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    let _ = update(
        &mut s,
        upsert_reply(create_req, "flow-studio-desk-lamp-at-sunset", true),
    );
    hub_lists(&mut s, vec![spec]);
    let _ = update(&mut s, Msg::EditRoutine("flow-studio-desk-lamp-at-sunset".to_owned()));
    s.routine_builder.name = TextEdit::new("Desk lamp at dusk");
    let (rename_req, _) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    let effects = update(
        &mut s,
        tracked_answer(
            rename_req,
            FLOW_UPSERT_RESPONSE_SCHEMA,
            json!({ "ok": false, "id": "flow-desk-lamp-at-dusk", "error": "no" }),
        ),
    );
    assert!(effects.is_empty(), "{effects:?}");
    let ids: Vec<&str> = s.flows.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["flow-studio-desk-lamp-at-sunset"]);
    assert_eq!(s.flows[0].name, "Studio desk lamp at sunset");
}

#[test]
fn activity_reads_days_in_the_homes_time_zone_and_tells_a_routine_that_did_not_run() {
    let mut s = State::default();
    let base = s.events.back().expect("demo activity").clone();
    let mut zone = base.clone();
    zone.id = "0196a1ee-0000-7000-8000-0000000000b1".to_owned();
    zone.path = "/system/time-zone".to_owned();
    zone.schema = "home.time_zone@1".to_owned();
    zone.kind = EventKind::Fact;
    zone.payload = json!({
        "name": "Asia/Dhaka",
        "offset_minutes": 360,
        "offsets": [{ "from": "2025-11-01T00:00:00Z", "minutes": 360 }]
    });
    let _ = update(&mut s, Msg::EventReceived(Box::new(zone)));
    let home = s.home_zone.clone().expect("the hub's zone is kept");
    assert_eq!(home.name.as_deref(), Some("Asia/Dhaka"));
    assert!(
        s.filtered_events().iter().all(|ev| ev.schema != "home.time_zone@1"),
        "the zone is the hub's own bookkeeping"
    );
    assert_eq!(s.clock_at_home("2026-12-05T17:58:25Z"), "11:58 PM");

    let mut missed = base;
    missed.id = "0196a1ee-0000-7000-8000-0000000000b2".to_owned();
    missed.path = "/adapters/flow".to_owned();
    missed.schema = "routine.run@1".to_owned();
    missed.kind = EventKind::Fact;
    missed.payload = json!({
        "routine_id": "flow-porch-at-7",
        "routine_name": "Porch light at 7",
        "outcome": "missed",
        "summary": "Didn't run at 7:00 AM: the hub was not running then. It runs at its next time.",
        "at": "2026-12-05T02:00:09Z"
    });
    let _ = update(&mut s, Msg::EventReceived(Box::new(missed)));
    let shown = s.filtered_events().into_iter().find(|ev| ev.schema == "routine.run@1").expect("in Activity");
    assert_eq!(
        crate::state::human_event_headline(Default::default(), shown),
        "Didn't run at 7:00 AM: the hub was not running then. It runs at its next time."
    );
}

#[test]
fn activity_tells_why_a_scene_setting_was_refused_under_the_scenes_name() {
    let mut s = State::default();
    let lamp = s.device_name("/home/living/lamp");
    let mut refused = s.events.back().expect("demo activity").clone();
    refused.id = "0196a1ee-0000-7000-8000-0000000000c1".to_owned();
    refused.path = "/adapters/flow".to_owned();
    refused.schema = "scene.run@1".to_owned();
    refused.kind = EventKind::Fact;
    refused.payload = json!({
        "scene_id": "scene-evening",
        "scene_name": "Evening",
        "refused": [
            { "path": "/home/living/lamp", "reason": "not allowed for the one who activated the scene" }
        ]
    });
    let _ = update(&mut s, Msg::EventReceived(Box::new(refused)));
    let shown = s.filtered_events().into_iter().find(|ev| ev.schema == "scene.run@1").expect("in Activity");
    assert_eq!(crate::state::scene_run_subject(shown).as_deref(), Some("Evening"));
    assert_eq!(
        crate::state::scene_run_words(&s, shown).as_deref(),
        Some(format!("{lamp} didn't change: not allowed for the one who activated the scene").as_str())
    );
    // Without the home's names, the hub's reasons alone.
    assert_eq!(
        crate::state::human_event_headline(Default::default(), shown),
        "Not every setting changed: not allowed for the one who activated the scene"
    );
}

#[test]
fn editing_a_held_device_change_saves_the_selected_condition_mode() {
    use wrath_routines::spec::ConditionMode;

    let mut s = connected();
    update(&mut s, Msg::OpenNewRoutine);
    update(&mut s, Msg::Routine(RoutineMsg::SetSubject(TriggerSubject {
        path: "/home/entry/front-door".into(),
        label: "Front Door".into(),
        change: DeviceChange::Opens,
    })));
    for (delta, minutes) in [(-1, 0), (1, 1), (1500, 1440), (-1425, 15)] {
        update(&mut s, Msg::StepRoutineHoldMinutes(delta));
        assert_eq!(s.routine_builder.spec.hold_minutes, minutes);
    }
    for from_hour in [7, 17] {
        update(&mut s, Msg::AddRoutineCondition(RoutineCondition::TimeWindow {
            from_hour, from_minute: 0, to_hour: from_hour + 1, to_minute: 0,
        }));
    }
    for mode in [ConditionMode::Any, ConditionMode::All, ConditionMode::Any] {
        update(&mut s, Msg::SetRoutineConditionMode(mode));
        let preview = s.routine_builder.spec.preview_sentence();
        assert!(preview.contains("stays open for 15 min"), "{preview}");
        assert_eq!(preview.contains(" or "), mode == ConditionMode::Any, "{preview}");
    }
    let saved = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(saved["condition_mode"], "any");
    assert_eq!(saved["transform"]["duration_ms"], 900_000);
    let reopened = crate::routine_wire::read(&saved).unwrap();
    assert_eq!(reopened.hold_minutes, 15);
    assert_eq!(reopened.condition_mode, ConditionMode::Any);
    let id = saved["id"].as_str().unwrap().to_owned();
    let run_effects = update(&mut s, Msg::Routine(RoutineMsg::RunNowIfConditions(id.clone())));
    let [Effect::SendManagementRequest { req_id: Some(run_req), .. }] = run_effects.as_slice() else {
        panic!("expected one run request: {run_effects:?}");
    };
    update(&mut s, tracked_answer(*run_req, crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA, json!({
        "ok": true, "id": id, "ran": false,
        "not_run": { "reason": "condition_not_met", "condition": 0 }
    })));
    assert!(s.routine_ui.last_run().unwrap().message.contains("any condition"));
}

fn live_flow_spec(id: &str, name: &str, enabled: bool) -> Value {
    let mut s = connected();
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let mut spec = upsert_spec(&update(&mut s, Msg::SaveRoutine));
    spec["id"] = json!(id);
    spec["name"] = json!(name);
    spec["enabled"] = json!(enabled);
    spec
}

fn upsert_reply(req_id: FlowReqId, id: &str, ok: bool) -> Msg {
    tracked_answer(
        req_id,
        FLOW_UPSERT_RESPONSE_SCHEMA,
        if ok {
            json!({ "ok": true, "id": id })
        } else {
            json!({ "ok": false, "id": id, "error": "refused" })
        },
    )
}

#[test]
fn concurrent_toggles_are_serialized_and_keep_the_confirmed_rollback_base() {
    // All four (req1, req2) outcomes for false -> true -> false.
    for (first_ok, second_ok, transport_fail, expected_active) in [
        (true, true, false, false),
        (true, false, false, true),
        (true, false, true, true),
        (false, true, false, false),
        (false, false, false, false),
    ] {
        let mut s = connected();
        let id = "flow-lamp";
        hub_lists(&mut s, vec![live_flow_spec(id, "Lamp", false)]);
        assert!(!s.flows[0].active);

        // First toggle goes out immediately (enabled: true).
        let (req1, spec1) = upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: id.to_owned() }));
        assert_eq!(spec1["enabled"], json!(true));
        assert!(s.flows[0].active);

        // Second toggle updates the optimistic row (false) and waits behind req1.
        let queued = update(&mut s, Msg::ToggleFlow { flow_id: id.to_owned() });
        assert!(queued.is_empty(), "second toggle must wait for req1: {queued:?}");
        assert!(!s.flows[0].active);
        assert!(s.routine_ui.ops().is_busy(id));

        // Settling req1 dispatches req2 (enabled: false) with a fresh FlowReqId.
        let next = update(&mut s, upsert_reply(req1, id, first_ok));
        let (req2, spec2) = upsert_req(&next);
        assert_ne!(req1, req2);
        assert_eq!(spec2["enabled"], json!(false));

        // A duplicate/stale reply or failure for req1 while req2 is active is ignored.
        assert!(update(&mut s, upsert_reply(req1, id, !first_ok)).is_empty());
        assert!(
            update(
                &mut s,
                Msg::ManagementRequestFailed {
                    req_id: Some(req1),
                    message: "stale".to_owned(),
                },
            )
            .is_empty()
        );
        assert!(s.routine_ui.ops().has_request(req2));

        // Settle req2.
        let final_msg = if transport_fail {
            Msg::ManagementRequestFailed {
                req_id: Some(req2),
                message: "Can't reach your hub.".to_owned(),
            }
        } else {
            upsert_reply(req2, id, second_ok)
        };
        assert!(update(&mut s, final_msg).is_empty());
        assert!(!s.routine_ui.ops().is_busy(id));
        assert_eq!(
            s.flows[0].active, expected_active,
            "first_ok={first_ok} second_ok={second_ok} transport_fail={transport_fail}"
        );
        assert_eq!(
            s.flows[0].raw_spec.as_ref().unwrap()["enabled"],
            json!(expected_active),
            "raw_spec must match confirmed active state"
        );
    }

    // Three quick toggles (false -> true -> false -> true): all failing returns to false;
    // first succeeding and the next two failing returns to true.
    for (first_ok, expected_active) in [(false, false), (true, true)] {
        let mut s = connected();
        let id = "flow-lamp";
        hub_lists(&mut s, vec![live_flow_spec(id, "Lamp", false)]);
        let (req1, _) = upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: id.to_owned() }));
        assert!(update(&mut s, Msg::ToggleFlow { flow_id: id.to_owned() }).is_empty());
        assert!(update(&mut s, Msg::ToggleFlow { flow_id: id.to_owned() }).is_empty());
        assert!(s.flows[0].active);

        let (req2, _) = upsert_req(&update(&mut s, upsert_reply(req1, id, first_ok)));
        let (req3, _) = upsert_req(&update(&mut s, upsert_reply(req2, id, false)));
        assert!(update(&mut s, upsert_reply(req3, id, false)).is_empty());
        assert_eq!(s.flows[0].active, expected_active);
        assert_eq!(s.flows[0].raw_spec.as_ref().unwrap()["enabled"], json!(expected_active));
        assert!(s.routine_ui.ops().is_empty());
    }
}

#[test]
fn unsolicited_sse_does_not_settle_or_dedup_away_a_tracked_reply_and_distinct_flows_are_independent() {
    let mut s = connected();
    hub_lists(
        &mut s,
        vec![
            live_flow_spec("flow-a", "Alpha", false),
            live_flow_spec("flow-b", "Beta", true),
        ],
    );
    let (req_a, _) = upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-a".to_owned() }));
    let (req_b, _) = upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-b".to_owned() }));
    assert_eq!(s.routine_ui.ops().len(), 2);

    // SSE delivers the exact same event id for flow-a before the HTTP POST completes.
    let sse_event = hub_event(
        FLOW_UPSERT_RESPONSE_SCHEMA,
        json!({ "ok": false, "id": "flow-a", "error": "denied" }),
    );
    let _ = update(&mut s, Msg::EventReceived(Box::new(sse_event.clone())));
    assert!(s.routine_ui.ops().has_request(req_a), "SSE must not settle req_a");
    assert!(s.flows.iter().find(|f| f.id == "flow-a").unwrap().active);

    // Out-of-order across flows: flow-b settles first.
    let _ = update(&mut s, upsert_reply(req_b, "flow-b", true));
    assert!(!s.routine_ui.ops().is_busy("flow-b"));
    assert!(!s.flows.iter().find(|f| f.id == "flow-b").unwrap().active);
    assert!(s.routine_ui.ops().has_request(req_a));

    // HTTP reply for flow-a carrying the already-seen SSE event id still settles and rolls back.
    let _ = update(
        &mut s,
        Msg::ManagementAnswered {
            req_id: req_a,
            outcome: Box::new(sse_event),
        },
    );
    assert!(!s.routine_ui.ops().is_busy("flow-a"));
    assert!(!s.flows.iter().find(|f| f.id == "flow-a").unwrap().active);
}

#[test]
fn rename_retire_failure_keeps_both_rows_and_drains_queued_edits() {
    let mut s = connected();
    let old = "flow-studio-desk-lamp-at-sunset";
    let new_id = "flow-desk-lamp-at-dusk";
    hub_lists(&mut s, vec![live_flow_spec(old, "Studio desk lamp at sunset", true)]);

    // Start a toggle, then queue a rename behind it while the toggle is in flight.
    let (toggle_req, _) = upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: old.to_owned() }));
    let _ = update(&mut s, Msg::EditRoutine(old.to_owned()));
    s.routine_builder.name = TextEdit::new("Desk lamp at dusk");
    let queued_rename = update(&mut s, Msg::SaveRoutine);
    assert!(queued_rename.is_empty(), "rename waits behind active toggle");
    assert!(s.routine_ui.ops().is_busy(new_id));

    // Toggle fails: confirmed base remains active = true, and rename is now dispatched.
    let (rename_req, renamed_spec) = upsert_req(&update(&mut s, upsert_reply(toggle_req, old, false)));
    assert_eq!(renamed_spec["id"], new_id);

    // Rename upsert succeeds -> retire request for old id is emitted.
    let retire_effects = update(&mut s, upsert_reply(rename_req, new_id, true));
    let retire_req = match retire_effects.as_slice() {
        [Effect::SendManagementRequest { body, req_id: Some(req_id) }] => {
            assert_eq!(body.schema, crate::protocol::FLOW_REMOVE_REQUEST_SCHEMA);
            assert_eq!(body.payload["id"], old);
            *req_id
        }
        other => panic!("expected tracked retire request, got {other:?}"),
    };

    // Queue a toggle on the new id while retire is still in flight.
    assert!(update(&mut s, Msg::ToggleFlow { flow_id: new_id.to_owned() }).is_empty());

    // Retire fails: old row (with its confirmed active = true) is reinserted alongside the new
    // row, the status explains both exist, and the queued toggle is dispatched.
    let after_retire = update(
        &mut s,
        tracked_answer(
            retire_req,
            crate::protocol::FLOW_REMOVE_RESPONSE_SCHEMA,
            json!({ "ok": false, "id": old, "error": "busy" }),
        ),
    );
    assert_eq!(s.flows.len(), 2);
    let old_row = s.flows.iter().find(|f| f.id == old).expect("old row restored");
    assert!(old_row.active, "restored old row uses confirmed base from before failed toggle");
    assert!(
        s.routines_status
            .as_deref()
            .is_some_and(|m| m.contains("kept the routine under its old name too")),
        "{:?}",
        s.routines_status
    );
    let (post_toggle_req, post_spec) = upsert_req(&after_retire);
    assert_eq!(post_spec["id"], new_id);
    assert!(update(&mut s, upsert_reply(post_toggle_req, new_id, true)).is_empty());
    assert!(s.routine_ui.ops().is_empty());
}

#[test]
fn failed_update_restores_full_row_and_delete_confirm_is_bound_to_flow_id() {
    let mut s = connected();
    hub_lists(
        &mut s,
        vec![
            live_flow_spec("flow-a", "Alpha", true),
            live_flow_spec("flow-b", "Beta", true),
        ],
    );
    let original = s.flows[0].clone();

    let _ = update(&mut s, Msg::EditRoutine("flow-a".to_owned()));
    let _ = update(&mut s, Msg::SetRoutineTriggerKind(TriggerKind::Sunrise));
    let (upd_req, _) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    assert_ne!(s.flows[0].trigger_summary, original.trigger_summary);
    let _ = update(&mut s, upsert_reply(upd_req, "flow-a", false));
    assert_eq!(s.flows[0], original, "refused edit restores the entire confirmed row");

    // Arming delete for flow-a cannot delete flow-b even if editing_id is swapped.
    let _ = update(&mut s, Msg::EditRoutine("flow-a".to_owned()));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmDelete));
    assert!(s.routine_ui.is_delete_armed("flow-a"));
    assert!(!s.routine_ui.is_delete_armed("flow-b"));
    s.routine_builder.editing_id = Some("flow-b".to_owned());
    assert!(update(&mut s, Msg::DeleteRoutine("flow-b".to_owned())).is_empty());
    assert_eq!(s.flows.len(), 2);
}

#[test]
fn cross_hub_switch_clears_all_pending_routine_state_and_never_deletes_on_new_hub() {
    let mut s = connected();
    let old_id = "flow-studio-desk-lamp-at-sunset";
    let new_id = "flow-desk-lamp-at-dusk";
    hub_lists(
        &mut s,
        vec![
            live_flow_spec(old_id, "Studio desk lamp at sunset", true),
            live_flow_spec("flow-other", "Other", true),
        ],
    );

    // Populate every piece of session-scoped RoutineUi state on hub A.
    let _ = update(&mut s, Msg::EditRoutine(old_id.to_owned()));
    s.routine_builder.name = TextEdit::new("Desk lamp at dusk");
    let (hub_a_rename_req, _) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    let (hub_a_toggle_req, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-other".to_owned() }));
    let run_effects = update(&mut s, Msg::Routine(RoutineMsg::RunNow("flow-other".to_owned())));
    let [Effect::SendManagementRequest { req_id: Some(hub_a_run_req), .. }] = run_effects.as_slice() else {
        panic!("expected tracked run: {run_effects:?}");
    };
    let hub_a_run_req = *hub_a_run_req;
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ToggleList("routine-room-list".to_owned())));
    let _ = update(&mut s, Msg::EditRoutine("flow-other".to_owned()));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmDelete));

    assert_eq!(s.routine_ui.ops().len(), 2);
    assert!(s.routine_ui.is_running("flow-other"));
    assert!(s.routine_ui.last_run().is_some());
    assert!(s.routine_ui.is_expanded("routine-room-list"));
    assert!(s.routine_ui.is_delete_armed("flow-other"));

    // Sign out of hub A and connect to hub B.
    let _ = update(&mut s, Msg::SignOut);
    assert!(s.routine_ui.ops().is_empty());
    assert!(!s.routine_ui.is_running("flow-other"));
    assert!(s.routine_ui.last_run().is_none());
    assert!(!s.routine_ui.is_expanded("routine-room-list"));
    assert!(!s.routine_ui.is_delete_armed("flow-other"));

    let _ = update(
        &mut s,
        Msg::SignInLink(crate::client::ConnectionConfig {
            base_url: "http://hub-b.local:8787".to_owned(),
            token: Some("token-b".to_owned()),
        }),
    );
    let mut snap = crate::empty_snapshot();
    snap.health.bus_id = "bus-b".to_owned();
    let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(snap)));

    // Hub B happens to have routines with the same old_id and new_id.
    hub_lists(
        &mut s,
        vec![
            live_flow_spec(old_id, "Hub B unrelated routine", true),
            live_flow_spec(new_id, "Desk lamp at dusk", true),
        ],
    );

    // Even unwrapped late replies from hub A are ignored because FlowReqId is monotonic and reset.
    assert!(update(&mut s, upsert_reply(hub_a_rename_req, new_id, true)).is_empty());
    assert!(update(&mut s, upsert_reply(hub_a_toggle_req, "flow-other", false)).is_empty());
    assert!(
        update(
            &mut s,
            tracked_answer(
                hub_a_run_req,
                crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA,
                json!({ "ok": true, "id": "flow-other", "ran": true }),
            ),
        )
        .is_empty()
    );
    assert!(s.routine_ui.last_run().is_none());

    // Toggling new_id on hub B and receiving ok: true MUST NOT emit a remove for old_id.
    let (hub_b_req, _) = upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: new_id.to_owned() }));
    assert!(hub_b_req > hub_a_rename_req && hub_b_req > hub_a_run_req);
    let follow_up = update(&mut s, upsert_reply(hub_b_req, new_id, true));
    assert!(follow_up.is_empty(), "hub A rename leaked to hub B: {follow_up:?}");
    assert!(s.flows.iter().any(|f| f.id == old_id));
}

#[test]
fn transient_disconnect_cancels_inflight_and_stale_run_replies_are_ignored() {
    let mut s = connected();
    hub_lists(&mut s, vec![live_flow_spec("flow-a", "Alpha", true)]);

    // Newer RunNow supersedes an older one; stale reply is ignored.
    let first = update(&mut s, Msg::Routine(RoutineMsg::RunNow("flow-a".to_owned())));
    let [Effect::SendManagementRequest { req_id: Some(run1), .. }] = first.as_slice() else {
        panic!("expected run1");
    };
    let run1 = *run1;
    let second = update(&mut s, Msg::Routine(RoutineMsg::RunNowIfConditions("flow-a".to_owned())));
    let [Effect::SendManagementRequest { req_id: Some(run2), .. }] = second.as_slice() else {
        panic!("expected run2");
    };
    let run2 = *run2;
    let _ = update(
        &mut s,
        tracked_answer(
            run1,
            crate::routine_edit::FLOW_RUN_RESPONSE_SCHEMA,
            json!({ "ok": false, "id": "flow-a", "error": "stale" }),
        ),
    );
    assert!(s.routine_ui.is_running("flow-a"), "stale run1 must not clear run2");
    assert_eq!(s.routine_ui.running_flow(run2), Some("flow-a"));

    let (toggle_req, _) = upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-a".to_owned() }));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ToggleList("routine-room-list".to_owned())));
    let _ = update(&mut s, Msg::EditRoutine("flow-a".to_owned()));
    let _ = update(&mut s, Msg::Routine(RoutineMsg::ArmDelete));

    // Transient disconnect drops in-flight ops, runs, in-progress notice, and armed delete,
    // while keeping expanded lists for the same hub.
    let _ = update(&mut s, Msg::TransportOffline(crate::hub_error::HubError::Unreachable));
    assert!(s.routine_ui.ops().is_empty());
    assert!(!s.routine_ui.is_running("flow-a"));
    assert!(s.routine_ui.last_run().is_none());
    assert!(!s.routine_ui.is_delete_armed("flow-a"));
    assert!(s.routine_ui.is_expanded("routine-room-list"));
    assert!(update(&mut s, upsert_reply(toggle_req, "flow-a", false)).is_empty());

    // A fresh SnapshotLoaded clears expanded lists too.
    let mut snap = crate::empty_snapshot();
    snap.health.bus_id = "bus-1".to_owned();
    let _ = update(&mut s, Msg::SnapshotLoaded(Box::new(snap)));
    assert!(!s.routine_ui.is_expanded("routine-room-list"));

    // A failed RunNow transport clears is_running and records the failure notice.
    hub_lists(&mut s, vec![live_flow_spec("flow-a", "Alpha", true)]);
    let third = update(&mut s, Msg::Routine(RoutineMsg::RunNow("flow-a".to_owned())));
    let [Effect::SendManagementRequest { req_id: Some(run3), .. }] = third.as_slice() else {
        panic!("expected run3");
    };
    let _ = update(
        &mut s,
        Msg::ManagementRequestFailed {
            req_id: Some(*run3),
            message: "Can't reach your hub.".to_owned(),
        },
    );
    assert!(!s.routine_ui.is_running("flow-a"));
    assert_eq!(
        s.routine_ui.last_run().map(|n| n.message.as_str()),
        Some("Can't reach your hub.")
    );
}

#[test]
fn rename_reserves_old_and_new_ids_and_refuses_occupied_destination() {
    use crate::routine_edit::{FlowEdit, FlowOpEffect, FlowOpEvent, RoutineUiEffect, RoutineUiEvent};
    use crate::state::RemovedFlow;

    let has_send = |effects: &[RoutineUiEffect]| {
        effects
            .iter()
            .any(|e| matches!(e, RoutineUiEffect::Flow(FlowOpEffect::Send { .. })))
    };

    // Part 1: renaming A -> B keeps both A and B reserved until retirement settles.
    let mut s = connected();
    let old = "flow-studio-desk-lamp-at-sunset";
    let new_id = "flow-desk-lamp-at-dusk";
    hub_lists(&mut s, vec![live_flow_spec(old, "Studio desk lamp at sunset", true)]);
    let original_row = s.flows[0].clone();

    let _ = update(&mut s, Msg::EditRoutine(old.to_owned()));
    s.routine_builder.name = TextEdit::new("Desk lamp at dusk");
    let (rename_req, renamed_spec) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    assert_eq!(renamed_spec["id"], new_id);
    assert!(s.routine_ui.ops().is_busy(old), "old id stays reserved during rename upsert");
    assert!(s.routine_ui.ops().is_busy(new_id), "new id is reserved during rename upsert");
    assert!(s.routine_ui.ops().reserved_ids().contains(old));
    assert!(s.routine_ui.ops().reserved_ids().contains(new_id));

    // Creating another routine with A's name via the UI must pick a fresh id, not A.
    let _ = update(&mut s, Msg::OpenNewRoutine);
    propose(&mut s, "At sunset, turn on Studio Desk Lamp");
    let _ = update(&mut s, Msg::ApplyRoutineProposal);
    let (create_req, created_spec) = upsert_req(&update(&mut s, Msg::SaveRoutine));
    let created_id = created_spec["id"].as_str().expect("created id").to_owned();
    assert_eq!(created_id, "flow-studio-desk-lamp-at-sunset-2");

    // Directly submitting Create(A) during RenamingUpsert is refused with no Send.
    let direct_create = s.routine_ui.step(RoutineUiEvent::FlowOp(FlowOpEvent::Submit(
        FlowEdit::Create {
            id: old.to_owned(),
            spec: live_flow_spec(old, "Studio desk lamp at sunset", true),
            target: Box::new(original_row.clone()),
        },
    )));
    assert!(!has_send(&direct_create), "must not create over retiring old id: {direct_create:?}");
    assert!(s.routine_ui.ops().has_request(rename_req));

    // Rename upsert succeeds -> retire request for A is sent; A stays reserved while retiring.
    let retire_effects = update(&mut s, upsert_reply(rename_req, new_id, true));
    let retire_req = match retire_effects.as_slice() {
        [Effect::SendManagementRequest { body, req_id: Some(req_id) }] => {
            assert_eq!(body.schema, crate::protocol::FLOW_REMOVE_REQUEST_SCHEMA);
            assert_eq!(body.payload["id"], old);
            *req_id
        }
        other => panic!("expected tracked retire request, got {other:?}"),
    };
    assert!(s.routine_ui.ops().is_busy(old), "old id stays reserved during rename retire");
    assert!(s.routine_ui.ops().is_busy(new_id), "new id stays reserved during rename retire");

    let direct_create_retiring = s.routine_ui.step(RoutineUiEvent::FlowOp(FlowOpEvent::Submit(
        FlowEdit::Create {
            id: old.to_owned(),
            spec: live_flow_spec(old, "Studio desk lamp at sunset", true),
            target: Box::new(original_row),
        },
    )));
    assert!(!has_send(&direct_create_retiring));

    // Retire settles -> both A and B are released, and the newly created A-2 survives intact.
    let _ = update(
        &mut s,
        tracked_answer(
            retire_req,
            crate::protocol::FLOW_REMOVE_RESPONSE_SCHEMA,
            json!({ "ok": true, "id": old }),
        ),
    );
    assert!(!s.routine_ui.ops().is_busy(old));
    assert!(!s.routine_ui.ops().is_busy(new_id));
    assert!(s.flows.iter().any(|f| f.id == created_id));
    assert!(s.flows.iter().any(|f| f.id == new_id));
    let _ = update(&mut s, upsert_reply(create_req, &created_id, true));
    assert!(s.routine_ui.ops().is_empty());

    // Part 2: rekeying a rename onto an occupied destination lane is refused without overwriting.
    let mut s2 = connected();
    hub_lists(
        &mut s2,
        vec![
            live_flow_spec("flow-a", "Alpha", true),
            live_flow_spec("flow-b", "Beta", true),
            live_flow_spec("flow-c", "Gamma", true),
        ],
    );
    let row_a = s2.flows[0].clone();
    let row_b = s2.flows[1].clone();
    let row_c = s2.flows[2].clone();
    let (req_a, _) = upsert_req(&update(&mut s2, Msg::ToggleFlow { flow_id: "flow-a".to_owned() }));
    let (req_b, _) = upsert_req(&update(&mut s2, Msg::ToggleFlow { flow_id: "flow-b".to_owned() }));

    // Active source (flow-a) -> occupied destination (flow-b): neither lane may be dropped/clobbered.
    let refused_active = s2.routine_ui.step(RoutineUiEvent::FlowOp(FlowOpEvent::Submit(
        FlowEdit::Rename {
            old_id: "flow-a".to_owned(),
            new_id: "flow-b".to_owned(),
            spec: live_flow_spec("flow-b", "Beta", false),
            old_row: Box::new(RemovedFlow { index: 0, summary: row_a }),
            target: Box::new(row_b.clone()),
        },
    )));
    assert!(!has_send(&refused_active));
    assert_eq!(s2.routine_ui.ops().len(), 2);
    assert!(s2.routine_ui.ops().has_request(req_a));
    assert!(s2.routine_ui.ops().has_request(req_b));

    // Idle source (flow-c) -> occupied destination (flow-b): refused without attaching to flow-b.
    let refused_idle = s2.routine_ui.step(RoutineUiEvent::FlowOp(FlowOpEvent::Submit(
        FlowEdit::Rename {
            old_id: "flow-c".to_owned(),
            new_id: "flow-b".to_owned(),
            spec: live_flow_spec("flow-b", "Beta", true),
            old_row: Box::new(RemovedFlow { index: 2, summary: row_c.clone() }),
            target: Box::new(row_b),
        },
    )));
    assert!(!has_send(&refused_idle));
    assert_eq!(s2.routine_ui.ops().len(), 2);
    assert!(!s2.routine_ui.ops().is_busy("flow-c"));

    // Self-rename (flow-c -> flow-c) is refused so a routine can never retire itself.
    let refused_self = s2.routine_ui.step(RoutineUiEvent::FlowOp(FlowOpEvent::Submit(
        FlowEdit::Rename {
            old_id: "flow-c".to_owned(),
            new_id: "flow-c".to_owned(),
            spec: live_flow_spec("flow-c", "Gamma", true),
            old_row: Box::new(RemovedFlow { index: 2, summary: row_c.clone() }),
            target: Box::new(row_c),
        },
    )));
    assert!(!has_send(&refused_self));
    assert!(!s2.routine_ui.ops().is_busy("flow-c"));

    // Settling flow-a and flow-b completes cleanly with no leaked queued rename.
    assert!(update(&mut s2, upsert_reply(req_a, "flow-a", true)).is_empty());
    assert!(update(&mut s2, upsert_reply(req_b, "flow-b", true)).is_empty());
    assert!(s2.routine_ui.ops().is_empty());
}

#[test]
fn list_loaded_mid_toggle_preserves_serialization_and_optimistic_view() {
    use crate::state::LastRun;

    let mut s = connected();
    hub_lists(
        &mut s,
        vec![
            live_flow_spec("flow-lamp", "Lamp", false),
            live_flow_spec("flow-other", "Other", true),
        ],
    );

    // Start toggle false -> true.
    let (req1, spec1) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    assert_eq!(spec1["enabled"], json!(true));

    // A stale list arrives (flow-lamp still false) alongside a fresh run and unrelated changes.
    let run_at = "2026-12-06T02:18:52Z";
    let expected_run = Some(LastRun::RanAt(
        crate::approval_words::timestamp_ms(run_at).expect("timestamp"),
    ));
    let _ = update(
        &mut s,
        hub_answer(
            crate::protocol::FLOW_LIST_RESPONSE_SCHEMA,
            json!({
                "ok": true,
                "flows": [
                    live_flow_spec("flow-lamp", "Lamp", false),
                    live_flow_spec("flow-other", "Other", false),
                    live_flow_spec("flow-third", "Third", true),
                ],
                "runs": {
                    "flow-lamp": { "at": run_at, "outcome": "ran", "summary": "Ran." }
                }
            }),
        ),
    );

    // Active request and optimistic row remain intact; unrelated rows and last_run update.
    assert!(s.routine_ui.ops().has_request(req1), "refresh must not drop active toggle");
    let lamp = s.flows.iter().find(|f| f.id == "flow-lamp").expect("lamp");
    assert!(lamp.active, "optimistic toggle stays visible over stale list");
    assert_eq!(lamp.raw_spec.as_ref().unwrap()["enabled"], json!(true));
    assert_eq!(lamp.last_run, expected_run);
    assert!(!s.flows.iter().find(|f| f.id == "flow-other").expect("other").active);
    assert!(s.flows.iter().any(|f| f.id == "flow-third"));

    // A second toggle queues behind req1 instead of racing it.
    let queued = update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() });
    assert!(queued.is_empty(), "second toggle must serialize behind req1: {queued:?}");
    assert!(!s.flows.iter().find(|f| f.id == "flow-lamp").unwrap().active);

    // Another overlapping list still preserves both req1 and the queued toggle's optimistic view.
    hub_lists(
        &mut s,
        vec![
            live_flow_spec("flow-lamp", "Lamp", true),
            live_flow_spec("flow-other", "Other", false),
        ],
    );
    assert!(s.routine_ui.ops().has_request(req1));
    assert!(!s.flows.iter().find(|f| f.id == "flow-lamp").unwrap().active);

    // req1 commits -> req2 (enabled: false) is dispatched; req2 fails -> rolls back to true.
    let (req2, spec2) = upsert_req(&update(&mut s, upsert_reply(req1, "flow-lamp", true)));
    assert_ne!(req1, req2);
    assert_eq!(spec2["enabled"], json!(false));
    assert!(update(&mut s, upsert_reply(req2, "flow-lamp", false)).is_empty());
    assert!(s.routine_ui.ops().is_empty());
    let lamp = s.flows.iter().find(|f| f.id == "flow-lamp").unwrap();
    assert!(lamp.active);
    assert_eq!(lamp.raw_spec.as_ref().unwrap()["enabled"], json!(true));
    assert_eq!(lamp.last_run, expected_run);

    // A single toggle refused after a stale list rolls back to the confirmed false base.
    let mut s2 = connected();
    hub_lists(&mut s2, vec![live_flow_spec("flow-lamp", "Lamp", false)]);
    let (only_req, _) =
        upsert_req(&update(&mut s2, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    hub_lists(&mut s2, vec![live_flow_spec("flow-lamp", "Lamp", false)]);
    assert!(s2.flows[0].active);
    assert!(update(&mut s2, upsert_reply(only_req, "flow-lamp", false)).is_empty());
    assert!(!s2.flows[0].active);
    assert!(s2.routine_ui.ops().is_empty());
}

#[test]
fn delete_confirmation_cannot_be_bypassed_through_routine_ui() {
    use crate::routine_edit::{
        FlowEdit, FlowOpEffect, FlowOpEvent, RoutineUi, RoutineUiEffect, RoutineUiEvent,
    };
    use crate::state::RemovedFlow;

    // Exhaustive match (no wildcard) guarantees at compile time that neither FlowEdit nor
    // FlowOpEvent exposes a public Delete variant that could bypass ConfirmDelete.
    fn public_event_kind(event: &FlowOpEvent) -> &'static str {
        match event {
            FlowOpEvent::Submit(edit) => match edit {
                FlowEdit::Create { .. } => "create",
                FlowEdit::Toggle { .. } => "toggle",
                FlowEdit::Update { .. } => "update",
                FlowEdit::Rename { .. } => "rename",
            },
            FlowOpEvent::Answered { .. } => "answered",
            FlowOpEvent::TransportFailed { .. } => "transport_failed",
            FlowOpEvent::ListLoaded { .. } => "list_loaded",
            FlowOpEvent::SessionReset => "session_reset",
        }
    }
    assert_eq!(public_event_kind(&FlowOpEvent::SessionReset), "session_reset");

    let mut s = connected();
    hub_lists(&mut s, vec![live_flow_spec("flow-a", "Alpha", true)]);
    let removed = RemovedFlow {
        index: 0,
        summary: s.flows[0].clone(),
    };

    let mut ui = RoutineUi::default();

    // Unarmed ConfirmDelete is rejected.
    assert_eq!(
        ui.step(RoutineUiEvent::ConfirmDelete {
            flow_id: "flow-a".to_owned(),
            removed: Box::new(removed.clone()),
        }),
        vec![RoutineUiEffect::DeleteNotArmed]
    );
    assert!(ui.ops().is_empty());

    // Armed for a different routine id is rejected.
    let _ = ui.step(RoutineUiEvent::ArmDelete {
        flow_id: "flow-b".to_owned(),
    });
    assert_eq!(
        ui.step(RoutineUiEvent::ConfirmDelete {
            flow_id: "flow-a".to_owned(),
            removed: Box::new(removed.clone()),
        }),
        vec![RoutineUiEffect::DeleteNotArmed]
    );
    assert!(ui.ops().is_empty());
    assert!(ui.is_delete_armed("flow-b"));

    // Disarmed ConfirmDelete is rejected.
    let _ = ui.step(RoutineUiEvent::ArmDelete {
        flow_id: "flow-a".to_owned(),
    });
    let _ = ui.step(RoutineUiEvent::DisarmDelete);
    assert_eq!(
        ui.step(RoutineUiEvent::ConfirmDelete {
            flow_id: "flow-a".to_owned(),
            removed: Box::new(removed.clone()),
        }),
        vec![RoutineUiEffect::DeleteNotArmed]
    );
    assert!(ui.ops().is_empty());

    // Armed for the exact id emits one removal and immediately disarms.
    let _ = ui.step(RoutineUiEvent::ArmDelete {
        flow_id: "flow-a".to_owned(),
    });
    let effects = ui.step(RoutineUiEvent::ConfirmDelete {
        flow_id: "flow-a".to_owned(),
        removed: Box::new(removed.clone()),
    });
    assert!(
        matches!(
            effects.as_slice(),
            [RoutineUiEffect::Flow(FlowOpEffect::Send { schema, payload, .. })]
                if *schema == crate::protocol::FLOW_REMOVE_REQUEST_SCHEMA
                    && payload["id"] == "flow-a"
        ),
        "expected one remove send, got {effects:?}"
    );
    assert!(!ui.is_delete_armed("flow-a"));

    // A second ConfirmDelete without re-arming is rejected.
    assert_eq!(
        ui.step(RoutineUiEvent::ConfirmDelete {
            flow_id: "flow-a".to_owned(),
            removed: Box::new(removed),
        }),
        vec![RoutineUiEffect::DeleteNotArmed]
    );
}

#[test]
fn refused_toggle_preserves_intervening_last_run_fact() {
    use crate::state::LastRun;

    let mut s = connected();
    let t1_str = "2026-12-06T02:18:52Z";
    let t2_str = "2026-12-06T02:25:00Z";
    let t1 = crate::approval_words::timestamp_ms(t1_str).expect("t1");
    let t2 = crate::approval_words::timestamp_ms(t2_str).expect("t2");
    let _ = update(
        &mut s,
        hub_answer(
            crate::protocol::FLOW_LIST_RESPONSE_SCHEMA,
            json!({
                "ok": true,
                "flows": [live_flow_spec("flow-lamp", "Lamp", true)],
                "runs": {
                    "flow-lamp": { "at": t1_str, "outcome": "ran", "summary": "Ran." }
                }
            }),
        ),
    );
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t1)));

    // Toggle off, receive a newer RanAt fact, then have the hub refuse the toggle.
    let (req1, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    assert!(!s.flows[0].active);
    let mut ran_fact = hub_event(
        "routine.run@1",
        json!({
            "routine_id": "flow-lamp",
            "routine_name": "Lamp",
            "outcome": "ran",
            "summary": "Ran.",
            "at": t2_str,
        }),
    );
    ran_fact.kind = EventKind::Fact;
    let _ = update(&mut s, Msg::EventReceived(Box::new(ran_fact)));
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t2)));

    let _ = update(&mut s, upsert_reply(req1, "flow-lamp", false));
    assert!(s.flows[0].active, "toggle rolled back");
    assert_eq!(s.flows[0].raw_spec.as_ref().unwrap()["enabled"], json!(true));
    assert_eq!(
        s.flows[0].last_run,
        Some(LastRun::RanAt(t2)),
        "refused toggle must preserve newer last_run"
    );

    // Toggle off again, receive a newer Message run fact, then fail transport.
    let (req2, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    let missed = "Missed: the hub was not running at 7:00 AM.";
    let mut missed_fact = hub_event(
        "routine.run@1",
        json!({
            "routine_id": "flow-lamp",
            "routine_name": "Lamp",
            "outcome": "missed",
            "summary": missed,
            "at": "2026-12-06T07:00:00Z",
        }),
    );
    missed_fact.kind = EventKind::Fact;
    let _ = update(&mut s, Msg::EventReceived(Box::new(missed_fact)));
    let _ = update(
        &mut s,
        Msg::ManagementRequestFailed {
            req_id: Some(req2),
            message: "Can't reach your hub.".to_owned(),
        },
    );
    assert!(s.flows[0].active);
    assert_eq!(s.flows[0].raw_spec.as_ref().unwrap()["enabled"], json!(true));
    let missed_at = crate::approval_words::timestamp_ms("2026-12-06T07:00:00Z").expect("missed_at");
    assert_eq!(
        s.flows[0].last_run,
        Some(LastRun::Message { at: Some(missed_at), text: missed.to_owned() })
    );
}

#[test]
fn stale_list_during_queued_toggle_does_not_overwrite_acknowledged_rollback_base() {
    let mut s = connected();
    hub_lists(&mut s, vec![live_flow_spec("flow-lamp", "Lamp", false)]);

    // Start disabled, toggle on (req1), and queue toggle off behind it.
    let (req1, spec1) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    assert_eq!(spec1["enabled"], json!(true));
    let queued = update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() });
    assert!(queued.is_empty(), "second toggle must queue behind req1: {queued:?}");
    assert!(!s.flows[0].active);

    // Hub accepts req1 (hub is now enabled); req2 (disabled) becomes active.
    let (req2, spec2) = upsert_req(&update(&mut s, upsert_reply(req1, "flow-lamp", true)));
    assert_ne!(req1, req2);
    assert_eq!(spec2["enabled"], json!(false));

    // A stale disabled list arrives while req2 is in flight.
    hub_lists(&mut s, vec![live_flow_spec("flow-lamp", "Lamp", false)]);
    assert!(s.routine_ui.ops().has_request(req2));
    assert!(!s.flows[0].active, "optimistic view of req2 remains visible");

    // Hub refuses req2; rollback must restore the acknowledged enabled state, not the stale list.
    assert!(update(&mut s, upsert_reply(req2, "flow-lamp", false)).is_empty());
    assert!(s.routine_ui.ops().is_empty());
    assert!(s.flows[0].active, "stale list must not clobber acknowledged enabled base");
    assert_eq!(s.flows[0].raw_spec.as_ref().unwrap()["enabled"], json!(true));
}

#[test]
fn stale_list_between_run_fact_and_refused_toggle_preserves_newer_last_run() {
    use crate::state::LastRun;

    let mut s = connected();
    let t1_str = "2026-12-06T02:18:52Z";
    let t2_str = "2026-12-06T02:25:00Z";
    let t1 = crate::approval_words::timestamp_ms(t1_str).expect("t1");
    let t2 = crate::approval_words::timestamp_ms(t2_str).expect("t2");
    let stale_list = || {
        hub_answer(
            crate::protocol::FLOW_LIST_RESPONSE_SCHEMA,
            json!({
                "ok": true,
                "flows": [live_flow_spec("flow-lamp", "Lamp", true)],
                "runs": {
                    "flow-lamp": { "at": t1_str, "outcome": "ran", "summary": "Ran." }
                }
            }),
        )
    };
    let _ = update(&mut s, stale_list());
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t1)));

    // Toggle off, receive a newer RanAt fact, receive a stale list (t1 and omitted), then refuse.
    let (req1, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    let mut ran_fact = hub_event(
        "routine.run@1",
        json!({
            "routine_id": "flow-lamp",
            "routine_name": "Lamp",
            "outcome": "ran",
            "summary": "Ran.",
            "at": t2_str,
        }),
    );
    ran_fact.kind = EventKind::Fact;
    let _ = update(&mut s, Msg::EventReceived(Box::new(ran_fact)));
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t2)));

    let _ = update(&mut s, stale_list());
    assert!(!s.flows[0].active);
    assert_eq!(
        s.flows[0].last_run,
        Some(LastRun::RanAt(t2)),
        "stale list must not wipe intervening RanAt fact"
    );
    hub_lists(&mut s, vec![live_flow_spec("flow-lamp", "Lamp", true)]);
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t2)));

    assert!(update(&mut s, upsert_reply(req1, "flow-lamp", false)).is_empty());
    assert!(s.flows[0].active, "toggle rolled back");
    assert_eq!(s.flows[0].raw_spec.as_ref().unwrap()["enabled"], json!(true));
    assert_eq!(
        s.flows[0].last_run,
        Some(LastRun::RanAt(t2)),
        "rollback after stale list must preserve newer RanAt fact"
    );

    // Same interleaving with a newer Message run fact.
    let (req2, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    let missed = "Missed: the hub was not running at 7:00 AM.";
    let missed_at_str = "2026-12-06T07:00:00Z";
    let missed_at = crate::approval_words::timestamp_ms(missed_at_str).expect("missed_at");
    let expected_missed = Some(LastRun::Message { at: Some(missed_at), text: missed.to_owned() });
    let mut missed_fact = hub_event(
        "routine.run@1",
        json!({
            "routine_id": "flow-lamp",
            "routine_name": "Lamp",
            "outcome": "missed",
            "summary": missed,
            "at": missed_at_str,
        }),
    );
    missed_fact.kind = EventKind::Fact;
    let _ = update(&mut s, Msg::EventReceived(Box::new(missed_fact)));
    let _ = update(&mut s, stale_list());
    assert_eq!(
        s.flows[0].last_run, expected_missed,
        "stale list must not wipe intervening Message run fact"
    );

    assert!(update(&mut s, upsert_reply(req2, "flow-lamp", false)).is_empty());
    assert!(s.flows[0].active);
    assert_eq!(
        s.flows[0].last_run, expected_missed,
        "rollback after stale list must preserve intervening Message run fact"
    );
}

#[test]
fn list_refresh_during_refused_toggle_orders_failure_and_success_by_run_time() {
    use crate::state::LastRun;

    let mut s = connected();
    let t0_str = "2026-12-06T02:18:52.1Z";
    let t1_str = "2026-12-06T02:18:52.250Z";
    let t2_str = "2026-12-06T02:18:52.9Z";
    let t3_str = "2026-12-06T07:00:00Z";
    let t4_str = "2026-12-06T07:05:00Z";
    let t1 = crate::approval_words::timestamp_ms(t1_str).expect("t1");
    let t2 = crate::approval_words::timestamp_ms(t2_str).expect("t2");
    let t3 = crate::approval_words::timestamp_ms(t3_str).expect("t3");
    let t4 = crate::approval_words::timestamp_ms(t4_str).expect("t4");
    let list_with_run = |at: &str, outcome: &str, summary: &str| {
        hub_answer(
            crate::protocol::FLOW_LIST_RESPONSE_SCHEMA,
            json!({
                "ok": true,
                "flows": [live_flow_spec("flow-lamp", "Lamp", true)],
                "runs": {
                    "flow-lamp": { "at": at, "outcome": outcome, "summary": summary }
                }
            }),
        )
    };

    let _ = update(&mut s, list_with_run(t1_str, "ran", "Ran."));
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t1)));

    // Older failed run (t0 < t1) from a list refresh must not overwrite RanAt(t1).
    let (req1, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    let _ = update(&mut s, list_with_run(t0_str, "failed", "Didn't finish: lamp was offline."));
    assert!(!s.flows[0].active);
    assert_eq!(
        s.flows[0].last_run,
        Some(LastRun::RanAt(t1)),
        "older failure from list must not replace newer RanAt"
    );
    assert!(update(&mut s, upsert_reply(req1, "flow-lamp", false)).is_empty());
    assert!(s.flows[0].active);
    assert_eq!(s.flows[0].raw_spec.as_ref().unwrap()["enabled"], json!(true));
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t1)));

    // Newer failed run (t2 > t1, fractional seconds) from a list refresh wins through refusal.
    let failed = "Didn't finish: lamp did not answer.";
    let expected_failed = Some(LastRun::Message { at: Some(t2), text: failed.to_owned() });
    let (req2, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    let _ = update(&mut s, list_with_run(t2_str, "failed", failed));
    assert!(!s.flows[0].active);
    assert_eq!(
        s.flows[0].last_run, expected_failed,
        "newer failure from list must replace older RanAt on optimistic row"
    );
    assert!(update(&mut s, upsert_reply(req2, "flow-lamp", false)).is_empty());
    assert!(s.flows[0].active);
    assert_eq!(s.flows[0].raw_spec.as_ref().unwrap()["enabled"], json!(true));
    assert_eq!(
        s.flows[0].last_run, expected_failed,
        "rollback must keep newer failure received from list"
    );

    // Message(t2) vs newer Message(t3), then stale Message(t2), through refusal.
    let missed = "Missed: the hub was not running at 7:00 AM.";
    let expected_missed = Some(LastRun::Message { at: Some(t3), text: missed.to_owned() });
    let (req3, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    let _ = update(&mut s, list_with_run(t3_str, "missed", missed));
    assert_eq!(s.flows[0].last_run, expected_missed);
    let _ = update(&mut s, list_with_run(t2_str, "failed", failed));
    assert_eq!(s.flows[0].last_run, expected_missed);
    assert!(update(&mut s, upsert_reply(req3, "flow-lamp", false)).is_empty());
    assert!(s.flows[0].active);
    assert_eq!(s.flows[0].last_run, expected_missed);

    // Message(t3) vs newer RanAt(t4) from a list refresh through refusal.
    let (req4, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    let _ = update(&mut s, list_with_run(t4_str, "ran", "Ran."));
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t4)));
    assert!(update(&mut s, upsert_reply(req4, "flow-lamp", false)).is_empty());
    assert!(s.flows[0].active);
    assert_eq!(s.flows[0].last_run, Some(LastRun::RanAt(t4)));

    // Same-timestamp late refusal (Message at t4) updates RanAt(t4) and survives refusal.
    let refused = "Didn't finish: no one allowed the change in time.";
    let expected_refused = Some(LastRun::Message { at: Some(t4), text: refused.to_owned() });
    let (req5, _) =
        upsert_req(&update(&mut s, Msg::ToggleFlow { flow_id: "flow-lamp".to_owned() }));
    let _ = update(&mut s, list_with_run(t4_str, "failed", refused));
    assert_eq!(s.flows[0].last_run, expected_refused);
    assert!(update(&mut s, upsert_reply(req5, "flow-lamp", false)).is_empty());
    assert!(s.flows[0].active);
    assert_eq!(s.flows[0].last_run, expected_refused);
}
