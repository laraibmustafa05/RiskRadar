#pragma once

// ==========================================================================
//  RiskRadar | Module 1: Dependency Parsing & Graph
//  File  : string_queue.hpp
//
//  Purpose : FIFO queue of package names used by the BFS traversal.
//  Data structure : singly linked list with front and rear pointers.
//  Operations : enqueue O(1), dequeue O(1), isEmpty O(1), size O(1).
//  Used by : DependencyGraph::analyzeBFS (graph_engine.hpp).
// ==========================================================================

#include <string>

using namespace std;

class StringQueue {
private:
    struct Node {
        string value;
        Node* next;
        explicit Node(const string& v) : value(v), next(nullptr) {}
    };
    Node* frontPtr;
    Node* rearPtr;
    int count;

public:
    StringQueue() : frontPtr(nullptr), rearPtr(nullptr), count(0) {}
    ~StringQueue() {
        while (!isEmpty()) dequeue();
    }

    bool isEmpty() const { return frontPtr == nullptr; }
    int size() const { return count; }

    void enqueue(const string& val) {
        Node* n = new Node(val);
        if (!rearPtr) frontPtr = rearPtr = n;
        else {
            rearPtr->next = n;
            rearPtr = n;
        }
        count++;
    }

    string dequeue() {
        if (isEmpty()) return "";
        Node* temp = frontPtr;
        string val = temp->value;
        frontPtr = frontPtr->next;
        if (!frontPtr) rearPtr = nullptr;
        delete temp;
        count--;
        return val;
    }
};
