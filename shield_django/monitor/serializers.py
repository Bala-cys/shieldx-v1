"""
ShieldX Monitor — DRF Serializers
"""
from rest_framework import serializers
from .models import DetectionEvent, IPReputation


class DetectionEventSerializer(serializers.ModelSerializer):
    class Meta:
        model  = DetectionEvent
        fields = "__all__"


class IPReputationSerializer(serializers.ModelSerializer):
    class Meta:
        model  = IPReputation
        fields = "__all__"
