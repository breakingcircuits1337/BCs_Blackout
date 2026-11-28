const test = require("node:test");
const assert = require("node:assert/strict");
const {indexGraph, search, neighborhood, bundleEdges} = require("./privacy_graph.js");
const nodes = [{id:"broker:a",label:"Alpha",kind:"broker"},{id:"broker:b",label:"Beta",kind:"broker"},
    {id:"domain:x",label:"example.org",kind:"domain"}];
const edges = [{from:"broker:a",to:"domain:x",kind:"website_domain",confidence:"observed"},
    {from:"broker:b",to:"domain:x",kind:"email_domain",confidence:"observed"},
    {from:"broker:a",to:"domain:x",kind:"privacy_domain",confidence:"observed"},
    {from:"broker:a",to:"broker:b",kind:"parent_of",confidence:"high"}];
const index = indexGraph({nodes,edges});
test("search by label, id and kind", () => {
    assert.equal(search(index,"ALPHA")[0].id,"broker:a");
    assert.equal(search(index,"example","broker").length,0);
    assert.equal(search(index,"domain:x")[0].kind,"domain");
});
test("bounded two-hop exploration and reverse edges", () => {
    const one = neighborhood(index,"domain:x",1);
    assert.equal(one.nodes.length,3);
    assert.equal(one.edges.length,4);
    const filtered = neighborhood(index,"broker:a",2,"all","observed");
    assert.equal(filtered.nodes.find(n => n.id === "broker:b").depth,2);
    assert.equal(filtered.edges.length,3);
});
test("reviewed-only and confidence filters", () => {
    assert.equal(neighborhood(index,"broker:a",2,"reviewed","high").edges.length,1);
    assert.equal(neighborhood(index,"broker:a",2,"reviewed","low").nodes.length,1);
});
test("parallel evidence stays intact", () => {
    const groups = bundleEdges(edges);
    assert.equal(groups.length,3);
    assert.equal(groups.reduce((n,g)=>n+g.length,0),4);
});
test("node cap and empty selection", () => {
    const result = neighborhood(index,"domain:x",2,"all","all",2);
    assert.equal(result.nodes.length,2);
    assert.equal(result.truncated,true);
    assert.equal(neighborhood(index,"missing").nodes.length,0);
});
