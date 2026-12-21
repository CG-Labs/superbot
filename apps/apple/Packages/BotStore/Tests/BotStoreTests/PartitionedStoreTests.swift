import BotAPI
import BotStore
import Testing

@Suite struct PartitionedStoreTests {
    let serverA = try! ServerEndpoint("https://a.example").id
    let serverB = try! ServerEndpoint("https://b.example").id

    @Test func serversReusingIDsNeverSeeEachOthersData() async {
        let store = PartitionedStore<[ThreadID]>()
        let onA = Partition(server: serverA, account: "acct_1")
        let onB = Partition(server: serverB, account: "acct_1")

        await store.replace(["thr_1"], for: onA)

        #expect(await store.value(for: onA) == ["thr_1"])
        #expect(await store.value(for: onB) == nil)
    }

    @Test func updateStartsFromTheDefaultAndKeepsChanges() async {
        let store = PartitionedStore<Int>()
        let partition = Partition(server: serverA, account: "acct_1")

        await store.update(partition, default: 0) { $0 += 2 }
        let after = await store.update(partition, default: 0) { $0 += 3 }

        #expect(after == 5)
        #expect(await store.value(for: partition) == 5)
    }

    @Test func purgingAServerKeepsOtherServers() async {
        let store = PartitionedStore<String>()
        let a1 = Partition(server: serverA, account: "acct_1")
        let a2 = Partition(server: serverA, account: "acct_2")
        let b1 = Partition(server: serverB, account: "acct_1")
        for partition in [a1, a2, b1] {
            await store.replace(partition.description, for: partition)
        }

        await store.purge(server: serverA)

        #expect(await store.partitions == [b1])
    }

    @Test func purgingAnAccountKeepsItsNeighbour() async {
        let store = PartitionedStore<String>()
        let a1 = Partition(server: serverA, account: "acct_1")
        let a2 = Partition(server: serverA, account: "acct_2")
        await store.replace("1", for: a1)
        await store.replace("2", for: a2)

        await store.purge(a1)

        #expect(await store.partitions == [a2])
    }

    @Test func purgingEverythingLeavesNothing() async {
        let store = PartitionedStore<String>()
        await store.replace("a", for: Partition(server: serverA, account: "acct_1"))
        await store.replace("b", for: Partition(server: serverB, account: "acct_1"))

        await store.purgeAll()

        #expect(await store.partitions.isEmpty)
    }
}
